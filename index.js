const express = require('express');
const crypto = require('crypto');
const { XeroClient } = require('xero-node');

const app = express();

// Capture exact raw bytes for accurate webhook HMAC verification
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

const xero = new XeroClient({
  clientId: process.env.XERO_CLIENT_ID,
  clientSecret: process.env.XERO_CLIENT_SECRET,
  grantType: 'client_credentials'
});

// 1. Root route (eliminates GET 404 / noise in Vercel logs)
app.get('/', (req, res) => {
  return res.status(200).json({ status: 'ok', service: 'paymentcloud-xero-bridge' });
});

// 2. Safe, read-only Xero connection test (visit in browser to verify Xero auth without creating an invoice!)
app.get('/api/health', async (req, res) => {
  try {
    await xero.getClientCredentialsToken();
    const tenants = await xero.updateTenants(false);
    const activeTenantId = tenants?.[0]?.tenantId;

    if (!activeTenantId) {
      return res.status(500).json({ ok: false, error: 'No Xero tenant found' });
    }

    // Read-only test using accounting.invoices.read scope (creates nothing in Xero)
    await xero.accountingApi.getInvoices(
      activeTenantId,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      1
    );

    return res.status(200).json({
      ok: true,
      message: 'Xero Custom Connection & scopes verified!',
      tenantId: activeTenantId
    });
  } catch (error) {
    const errorDetails = error.response?.body || error.message;
    return res.status(500).json({ ok: false, details: errorDetails });
  }
});

// Helper: Verify both standard HMAC and NMI/PaymentCloud "t=timestamp,s=signature" headers
function verifyWebhookSignature(req, secret) {
  const sigHeader =
    req.headers['webhook-signature'] ||
    req.headers['x-signature'] ||
    req.headers['signature'];

  if (!secret || !sigHeader) return true; // Keep permissive if header is absent

  const rawString = req.rawBody ? req.rawBody.toString('utf8') : JSON.stringify(req.body || {});

  // Format A: NMI / PaymentCloud style "t=123456789,s=abcdef..."
  if (sigHeader.includes('t=') && sigHeader.includes('s=')) {
    const parts = Object.fromEntries(
      sigHeader.split(',').map(part => part.trim().split('='))
    );
    if (parts.t && parts.s) {
      const expectedNmiSig = crypto
        .createHmac('sha256', secret)
        .update(`${parts.t}.${rawString}`)
        .digest('hex');
      if (parts.s === expectedNmiSig) return true;
    }
  }

  // Format B: Direct SHA-256 HMAC of rawBody (or JSON fallback)
  const cleanSig = sigHeader.replace(/^sha256=/i, '').trim();
  const expectedRawSig = crypto
    .createHmac('sha256', secret)
    .update(rawString)
    .digest('hex');

  return cleanSig === expectedRawSig;
}

app.post('/api/webhook', async (req, res) => {
  try {
    const payload = req.body || {};

    // 1. Verify PaymentCloud Webhook Signature
    if (!verifyWebhookSignature(req, process.env.PAYMENTCLOUD_SIGNING_KEY)) {
      console.warn('Rejected webhook: invalid signature');
      return res.status(401).json({ error: 'Invalid webhook signature' });
    }

    // 2. Filter out non-sale events if event_type is provided (e.g., declines/voids)
    const eventType = String(payload.event_type || payload.type || '').toLowerCase();
    if (eventType && (eventType.includes('failure') || eventType.includes('decline') || eventType.includes('void'))) {
      return res.status(200).json({
        success: true,
        skipped: true,
        message: `Ignored non-sale event: ${eventType}`
      });
    }

    // 3. Extract Data (supports both flat payloads and NMI nested event_body payloads)
    const data = payload.event_body || payload.data || payload;

    const transactionId = String(
      data.transaction_id || data.id || payload.transaction_id || payload.id || ''
    ).trim();

    const rawAmount =
      data.action?.amount ??
      data.amount ??
      data.amount_gross ??
      data.requested_amount ??
      payload.amount ??
      payload.amount_gross ??
      0;
    const grossAmount = parseFloat(rawAmount);

    if (!transactionId || !Number.isFinite(grossAmount) || grossAmount <= 0) {
      return res.status(200).json({
        success: true,
        skipped: true,
        message: 'Skipped: missing transaction_id or non-positive amount'
      });
    }

    const firstName = data.billing_address?.first_name || data.first_name || '';
    const lastName = data.billing_address?.last_name || data.last_name || '';
    const fullName = `${firstName} ${lastName}`.trim();

    const customerName =
      data.customer_name ||
      payload.customer_name ||
      fullName ||
      data.billing_address?.company ||
      data.company ||
      'PaymentCloud Customer';

    const xeroReference = `PaymentCloud Ref: ${transactionId}`;

    // 4. Authenticate with Xero (pass false to skip /Organisation call)
    await xero.getClientCredentialsToken();
    const tenants = await xero.updateTenants(false);
    if (!tenants || tenants.length === 0) {
      throw new Error('No Xero tenants connected to this Custom Connection');
    }
    const activeTenantId = tenants[0].tenantId;

    // 5. Idempotency Check: skip if this transaction was already synced to Xero
    const escapedRef = xeroReference.replace(/"/g, '\\"');
    const existing = await xero.accountingApi.getInvoices(
      activeTenantId,
      undefined,
      `Reference=="${escapedRef}"`
    );

    if (existing.body?.invoices?.length > 0) {
      return res.status(200).json({
        success: true,
        alreadySynced: true,
        message: 'Transaction already synced to Xero',
        xeroInvoiceId: existing.body.invoices[0].invoiceID
      });
    }

    // 6. Construct Invoice Payload for Xero
    const today = new Date().toISOString().split('T')[0];
    const invoiceData = {
      invoices: [
        {
          type: 'ACCREC',
          contact: { name: customerName },
          date: today,
          dueDate: today,
          reference: xeroReference,
          status: 'AUTHORISED',
          lineItems: [
            {
              description: `Sale - Transaction ID: ${transactionId}`,
              quantity: 1,
              unitAmount: grossAmount,
              accountCode: process.env.XERO_REVENUE_ACCOUNT || '4000'
            }
          ]
        }
      ]
    };

    // 7. Create Entry in Xero via API
    const response = await xero.accountingApi.createInvoices(activeTenantId, invoiceData);

    return res.status(200).json({
      success: true,
      message: 'Transaction synced to Xero',
      xeroInvoiceId: response.body.invoices[0].invoiceID
    });

  } catch (error) {
    const errorDetails = error.response?.body || error.message;
    console.error('Error processing webhook:', JSON.stringify(errorDetails));
    return res.status(500).json({ error: 'Failed to process transaction', details: errorDetails });
  }
});

module.exports = app;
