const express = require('express');
const crypto = require('crypto');
const { XeroClient } = require('xero-node');

const app = express();
app.use(express.json());

const xero = new XeroClient({
  clientId: process.env.XERO_CLIENT_ID,
  clientSecret: process.env.XERO_CLIENT_SECRET,
  grantType: 'client_credentials'
});

app.post('/api/webhook', async (req, res) => {
  try {
    const payload = req.body;
    const signature = req.headers['x-signature'] || req.headers['signature'];

    // 1. Verify PaymentCloud Webhook Signature
    if (process.env.PAYMENTCLOUD_SIGNING_KEY && signature) {
      const expectedSignature = crypto
        .createHmac('sha256', process.env.PAYMENTCLOUD_SIGNING_KEY)
        .update(JSON.stringify(payload))
        .digest('hex');

      if (signature !== expectedSignature) {
        return res.status(401).json({ error: 'Invalid webhook signature' });
      }
    }

    // 2. Extract Data from PaymentCloud Payload
    const transactionId = payload.transaction_id || payload.id || 'N/A';
    const grossAmount = parseFloat(payload.amount || payload.amount_gross || 0);
    const customerName = payload.customer_name || payload.billing_address?.first_name || 'PaymentCloud Customer';

    // 3. Authenticate with Xero (pass false to skip /Organisation call)
    await xero.getClientCredentialsToken();
    const tenants = await xero.updateTenants(false);
    const activeTenantId = tenants[0].tenantId;

    // 4. Construct Invoice/Transaction Payload for Xero
    const invoiceData = {
      invoices: [
        {
          type: 'ACCREC',
          contact: { name: customerName },
          date: new Date().toISOString().split('T')[0],
          dueDate: new Date().toISOString().split('T')[0],
          reference: `PaymentCloud Ref: ${transactionId}`,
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

    // 5. Create Entry in Xero via API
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
