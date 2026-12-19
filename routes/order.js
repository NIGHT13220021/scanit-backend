const express  = require('express');
const router   = express.Router();
const Razorpay = require('razorpay');
const crypto   = require('crypto');
const QRCode   = require('qrcode');
const { v4: uuidv4 } = require('uuid');
const db       = require('../db');
const { authenticate } = require('../middleware/auth');
require('dotenv').config();

const razorpay = new Razorpay({
  key_id:     process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET,
});

// ── Helpers ──────────────────────────────────────────────
const newOrderNumber = () => 'ORYN-' + Date.now();

const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// Cart total is ALWAYS calculated here, never taken from the app.
const getCartTotal = async (session_id, user_id) => {
  const r = await db.query(
    `SELECT SUM(ci.quantity * ci.price_at_scan) AS total
     FROM cart_items ci
     JOIN sessions s ON s.id = ci.session_id
     WHERE ci.session_id = $1 AND s.user_id = $2 AND s.status = 'active'`,
    [session_id, user_id]
  );
  const t = parseFloat(r.rows[0].total);
  return t > 0 ? t : null;
};

// The ONLY place where an order becomes "paid".
// Creates the exit QR, closes the session, reduces stock. Safe to call twice (returns null the 2nd time).
const finalizeOrder = async (order_id, razorpayPaymentId = null) => {
  const exitQR = uuidv4();
  const expiry = new Date(Date.now() + 30 * 60 * 1000);

  const upd = await db.query(
    `UPDATE orders
     SET payment_status      = 'paid',
         exit_qr_code        = $2,
         exit_qr_expires     = $3,
         razorpay_payment_id = COALESCE($4, razorpay_payment_id)
     WHERE id = $1 AND payment_status IN ('pending', 'failed')
     RETURNING *`,
    [order_id, exitQR, expiry, razorpayPaymentId]
  );
  if (upd.rows.length === 0) return null;
  const order = upd.rows[0];

  const stats = (await db.query(
    `SELECT COUNT(*) AS item_count, SUM(quantity * price_at_scan) AS total
     FROM cart_items WHERE session_id = $1`, [order.session_id]
  )).rows[0];

  await db.query(
    `UPDATE sessions
     SET status='completed', exit_time=NOW(), payment_time=NOW(),
         total_amount=$1, item_count=$2,
         duration_mins=ROUND(EXTRACT(EPOCH FROM (NOW()-entry_time))/60)
     WHERE id=$3`,
    [stats.total || 0, stats.item_count || 0, order.session_id]
  );

  try {
    await db.query(
      `UPDATE store_products sp
       SET stock_quantity = GREATEST(0, sp.stock_quantity - ci.quantity),
           in_stock       = (GREATEST(0, sp.stock_quantity - ci.quantity) > 0),
           is_available   = (GREATEST(0, sp.stock_quantity - ci.quantity) > 0)
       FROM cart_items ci JOIN orders o ON o.session_id = ci.session_id
       WHERE o.id = $1 AND sp.product_id = ci.product_id
         AND sp.store_id = o.store_id AND sp.stock_quantity IS NOT NULL`,
      [order_id]
    );
  } catch (e) { console.error('Stock decrement (non-fatal):', e.message); }

  return order;
};

// Staff routes use a secret key header. Put STAFF_API_KEY in .env.
// (Later: replace with a proper staff login.)
const staffOnly = (req, res, next) => {
  const key = req.headers['x-staff-key'];
  const expected = process.env.STAFF_API_KEY;
  if (!expected || !key || !safeEqual(key, expected))
    return res.status(403).json({ error: 'Staff only' });
  next();
};

// ── POST /api/order/create  (Razorpay checkout) ──────────
router.post('/create', authenticate, async (req, res) => {
  const { session_id } = req.body;
  try {
    const total = await getCartTotal(session_id, req.user.id);
    if (!total) return res.status(400).json({ error: 'Cart is empty' });

    const orderNumber = newOrderNumber();
    const razorpayOrder = await razorpay.orders.create({
      amount: Math.round(total * 100), currency: 'INR', receipt: orderNumber,
    });

    const order = await db.query(
      `INSERT INTO orders
         (order_number, session_id, user_id, store_id, total, subtotal, payment_status, razorpay_order_id)
       SELECT $1, $2, $3, store_id, $4, $4, 'pending', $5
       FROM sessions WHERE id = $2
       RETURNING *`,
      [orderNumber, session_id, req.user.id, total, razorpayOrder.id]
    );

    return res.json({
      success: true, order_id: order.rows[0].id,
      razorpay_order_id: razorpayOrder.id, amount: razorpayOrder.amount,
      currency: 'INR', key_id: process.env.RAZORPAY_KEY_ID,
    });
  } catch (error) {
    console.error('Create order error:', error.message);
    return res.status(500).json({ error: 'Could not create order' });
  }
});

// ── POST /api/order/verify  (Razorpay checkout) ──────────
router.post('/verify', authenticate, async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature, order_id } = req.body;
  try {
    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature || !order_id)
      return res.status(400).json({ error: 'Missing payment details' });

    // The order must belong to this user AND to this Razorpay order
    const found = await db.query(
      `SELECT id FROM orders WHERE id = $1 AND user_id = $2 AND razorpay_order_id = $3`,
      [order_id, req.user.id, razorpay_order_id]
    );
    if (found.rows.length === 0) return res.status(404).json({ error: 'Order not found' });

    const expected = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
      .update(razorpay_order_id + '|' + razorpay_payment_id).digest('hex');
    if (!safeEqual(expected, razorpay_signature))
      return res.status(400).json({ error: 'Payment verification failed' });

    let order = await finalizeOrder(order_id, razorpay_payment_id);
    if (!order) {
      // Already processed (double tap / retry): return the same result
      const again = await db.query(`SELECT * FROM orders WHERE id = $1`, [order_id]);
      order = again.rows[0];
      if (order.payment_status !== 'paid')
        return res.status(409).json({ error: 'Order can not be paid' });
    }

    return res.json({
      success: true, exit_qr: order.exit_qr_code,
      exit_qr_image: await QRCode.toDataURL(order.exit_qr_code),
      exit_qr_expires: order.exit_qr_expires, message: 'Payment successful!',
    });
  } catch (error) {
    console.error('Verify payment error:', error.message);
    return res.status(500).json({ error: 'Payment verification failed' });
  }
});

// ── POST /api/order/upi-init ─────────────────────────────
// Creates a PENDING order and returns the UPI link (amount is fixed by the server).
const UPI_ID_RE = /^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}$/;
router.post('/upi-init', authenticate, async (req, res) => {
  const { session_id, upi_id, upi_name } = req.body;
  try {
    if (!UPI_ID_RE.test(upi_id || ''))
      return res.status(400).json({ error: 'Store UPI ID is missing. Scan the store QR again.' });

    const total = await getCartTotal(session_id, req.user.id);
    if (!total) return res.status(400).json({ error: 'Cart is empty' });

    // Only one open UPI order per session
    await db.query(
      `UPDATE orders SET payment_status = 'cancelled'
       WHERE session_id = $1 AND payment_method = 'upi' AND payment_status = 'pending'`,
      [session_id]
    );

    const orderNumber = newOrderNumber();
    const order = await db.query(
      `INSERT INTO orders
         (order_number, session_id, user_id, store_id, total, subtotal, payment_status, payment_method)
       SELECT $1, $2, $3, store_id, $4, $4, 'pending', 'upi'
       FROM sessions WHERE id = $2
       RETURNING id`,
      [orderNumber, session_id, req.user.id, total]
    );

    const q = (v) => encodeURIComponent(v);
    const pay_url =
      `upi://pay?pa=${q(upi_id)}&pn=${q(String(upi_name || 'Store').slice(0, 40))}` +
      `&am=${total.toFixed(2)}&cu=INR&tr=${q(orderNumber)}&tn=${q('ScanIt ' + orderNumber)}`;

    return res.json({
      success: true, order_id: order.rows[0].id,
      order_number: orderNumber, amount: total, pay_url,
    });
  } catch (error) {
    console.error('UPI init error:', error.message);
    return res.status(500).json({ error: 'Could not start UPI payment' });
  }
});

// ── POST /api/order/cash-request ─────────────────────────
router.post('/cash-request', authenticate, async (req, res) => {
  const { session_id } = req.body;
  try {
    const total = await getCartTotal(session_id, req.user.id);
    if (!total) return res.status(400).json({ error: 'Cart is empty' });

    await db.query(
      `UPDATE orders SET payment_status = 'cancelled'
       WHERE session_id = $1 AND payment_method = 'cash' AND payment_status = 'pending'`,
      [session_id]
    );

    const orderNumber = newOrderNumber();
    const cashCode    = String(crypto.randomInt(1000, 10000));
    const order = await db.query(
      `INSERT INTO orders
         (order_number, session_id, user_id, store_id, total, subtotal, payment_status, payment_method, cash_code)
       SELECT $1, $2, $3, store_id, $4, $4, 'pending', 'cash', $5
       FROM sessions WHERE id = $2
       RETURNING id`,
      [orderNumber, session_id, req.user.id, total, cashCode]
    );

    return res.json({
      success: true, order_id: order.rows[0].id, order_number: orderNumber,
      cash_code: cashCode, amount: total,
    });
  } catch (error) {
    console.error('Cash request error:', error.message);
    return res.status(500).json({ error: 'Could not create cash order' });
  }
});

// ── Staff: list pending UPI/cash orders ──────────────────
router.get('/staff/pending', staffOnly, async (req, res) => {
  try {
    const r = await db.query(
      `SELECT id, order_number, total, payment_method, cash_code, created_at
       FROM orders
       WHERE payment_status = 'pending' AND payment_method IN ('upi', 'cash')
       ORDER BY created_at DESC LIMIT 50`
    );
    return res.json({ success: true, orders: r.rows });
  } catch (e) {
    console.error('Staff pending error:', e.message);
    return res.status(500).json({ error: 'Could not load orders' });
  }
});

// ── Staff: approve after seeing the money (sound box / UPI app / cash in hand) ──
router.post('/staff/approve', staffOnly, async (req, res) => {
  const { order_id } = req.body;
  try {
    const check = await db.query(
      `SELECT id FROM orders WHERE id = $1 AND payment_status = 'pending' AND payment_method IN ('upi', 'cash')`,
      [order_id]
    );
    if (check.rows.length === 0)
      return res.status(404).json({ error: 'Order not found or already processed' });

    const order = await finalizeOrder(order_id);
    if (!order) return res.status(409).json({ error: 'Already processed' });
    await db.query(`UPDATE orders SET cash_code = NULL WHERE id = $1`, [order_id]);
    return res.json({ success: true, order_id, order_number: order.order_number, amount: order.total });
  } catch (e) {
    console.error('Staff approve error:', e.message);
    return res.status(500).json({ error: 'Could not approve payment' });
  }
});

// ── GET /api/order/history ───────────────────────────────
router.get('/history', authenticate, async (req, res) => {
  try {
    const result = await db.query(
      `SELECT
         o.id, o.order_number, o.total, o.subtotal,
         o.payment_status, o.razorpay_payment_id, o.created_at,
         s.name as store_name,
         COALESCE(
           json_agg(
             json_build_object(
               'name', p.name, 'brand', p.brand, 'quantity', ci.quantity,
               'price', ci.price_at_scan, 'item_total', ci.quantity * ci.price_at_scan,
               'gst_percent', COALESCE(sp.gst_percent, 0)
             )
           ) FILTER (WHERE p.id IS NOT NULL), '[]'
         ) as items
       FROM orders o
       LEFT JOIN stores s          ON s.id = o.store_id
       LEFT JOIN sessions ses      ON ses.id = o.session_id
       LEFT JOIN cart_items ci     ON ci.session_id = o.session_id
       LEFT JOIN products p        ON p.id = ci.product_id
       LEFT JOIN store_products sp ON sp.product_id = p.id AND sp.store_id = o.store_id
       WHERE o.user_id = $1 AND o.payment_status = 'paid'
       GROUP BY o.id, s.name
       ORDER BY o.created_at DESC
       LIMIT 50`,
      [req.user.id]
    );
    return res.json({ success: true, orders: result.rows });
  } catch (error) {
    console.error('Order history error:', error.message);
    return res.status(500).json({ error: 'Could not fetch order history' });
  }
});

// ── GET /api/order/:id/status  (app polls this) ──────────
router.get('/:id/status', authenticate, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ error: 'Order not found' });
    const r = await db.query(
      `SELECT order_number, payment_status, exit_qr_code, exit_qr_expires
       FROM orders WHERE id = $1 AND user_id = $2`,
      [req.params.id, req.user.id]
    );
    if (r.rows.length === 0) return res.status(404).json({ error: 'Order not found' });

    const o = r.rows[0];
    const status = o.payment_status === 'paid' ? 'paid'
                 : o.payment_status === 'pending' ? 'pending' : 'failed';
    return res.json({
      success: true, status, order_number: o.order_number,
      exit_qr:         status === 'paid' ? o.exit_qr_code    : null, // never before payment
      exit_qr_expires: status === 'paid' ? o.exit_qr_expires : null,
    });
  } catch (error) {
    console.error('Status error:', error.message);
    return res.status(500).json({ error: 'Could not check status' });
  }
});

// ── GET /api/order/:id/receipt ───────────────────────────
router.get('/:id/receipt', authenticate, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ error: 'Order not found' });
    const orderResult = await db.query(
      `SELECT o.*, s.name as store_name
       FROM orders o JOIN stores s ON s.id = o.store_id
       WHERE o.id = $1 AND o.user_id = $2`,
      [req.params.id, req.user.id]
    );
    if (orderResult.rows.length === 0)
      return res.status(404).json({ error: 'Order not found' });

    const order  = orderResult.rows[0];
    const isPaid = order.payment_status === 'paid';

    const itemsResult = await db.query(
      `SELECT
         ci.quantity, ci.price_at_scan AS price,
         ci.quantity * ci.price_at_scan AS item_total,
         p.name, p.brand, p.category, p.barcode,
         COALESCE(sp.gst_percent, 0) AS gst_percent,
         ROUND((ci.price_at_scan / (1 + COALESCE(sp.gst_percent,0)/100)) * ci.quantity, 2) AS base_amount,
         ROUND(ci.price_at_scan * ci.quantity
           - (ci.price_at_scan / (1 + COALESCE(sp.gst_percent,0)/100)) * ci.quantity, 2) AS gst_amount
       FROM cart_items ci
       JOIN products p ON p.id = ci.product_id
       LEFT JOIN store_products sp ON sp.product_id = p.id AND sp.store_id = $2
       WHERE ci.session_id = $1
       ORDER BY p.name`,
      [order.session_id, order.store_id]
    );

    const items      = itemsResult.rows;
    const subtotal   = items.reduce((s, i) => s + parseFloat(i.base_amount || 0), 0);
    const totalGst   = items.reduce((s, i) => s + parseFloat(i.gst_amount  || 0), 0);
    const grandTotal = subtotal + totalGst;

    const gstSlabs = {};
    items.forEach(item => {
      const rate = parseFloat(item.gst_percent || 0);
      const key  = `${rate}`;
      if (!gstSlabs[key]) gstSlabs[key] = { rate, taxable: 0, cgst: 0, sgst: 0, total_gst: 0 };
      const gstAmt = parseFloat(item.gst_amount || 0);
      gstSlabs[key].taxable   += parseFloat(item.base_amount || 0);
      gstSlabs[key].cgst      += gstAmt / 2;
      gstSlabs[key].sgst      += gstAmt / 2;
      gstSlabs[key].total_gst += gstAmt;
    });

    return res.json({
      success: true,
      order: {
        id: order.id, order_number: order.order_number, store_name: order.store_name,
        total: order.total, payment_status: order.payment_status,
        payment_method: order.payment_method || 'razorpay',
        razorpay_payment_id: order.razorpay_payment_id,
        exit_qr_code:    isPaid ? order.exit_qr_code    : null, // only after payment
        exit_qr_expires: isPaid ? order.exit_qr_expires : null,
        created_at: order.created_at,
      },
      items,
      bill_summary: {
        subtotal: subtotal.toFixed(2), total_gst: totalGst.toFixed(2),
        grand_total: grandTotal.toFixed(2),
        cgst: (totalGst / 2).toFixed(2), sgst: (totalGst / 2).toFixed(2),
        gst_slabs: Object.values(gstSlabs).map(g => ({
          rate: g.rate, taxable: g.taxable.toFixed(2), cgst: g.cgst.toFixed(2),
          sgst: g.sgst.toFixed(2), total_gst: g.total_gst.toFixed(2),
        })),
      },
    });
  } catch (error) {
    console.error('Receipt error:', error.message);
    return res.status(500).json({ error: 'Could not load receipt' });
  }
});

// ── GET /api/order/:id ───────────────────────────────────
router.get('/:id', authenticate, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ error: 'Order not found' });
    const orderResult = await db.query(
      `SELECT o.*, s.name as store_name
       FROM orders o JOIN stores s ON s.id = o.store_id
       WHERE o.id = $1 AND o.user_id = $2`,
      [req.params.id, req.user.id]
    );
    if (orderResult.rows.length === 0)
      return res.status(404).json({ error: 'Order not found' });

    const order = orderResult.rows[0];
    const itemsResult = await db.query(
      `SELECT ci.quantity, ci.price_at_scan as price,
              ci.quantity * ci.price_at_scan as item_total,
              p.name, p.brand, p.category, COALESCE(sp.gst_percent, 0) AS gst_percent
       FROM cart_items ci
       JOIN products p ON p.id = ci.product_id
       LEFT JOIN store_products sp ON sp.product_id = p.id AND sp.store_id = $2
       WHERE ci.session_id = $1`,
      [order.session_id, order.store_id]
    );

    return res.json({
      success: true,
      order: {
        id: order.id, order_number: order.order_number, store_name: order.store_name,
        total: order.total, payment_status: order.payment_status,
        razorpay_payment_id: order.razorpay_payment_id, created_at: order.created_at,
      },
      items: itemsResult.rows,
    });
  } catch (error) {
    console.error('Get order error:', error.message);
    return res.status(500).json({ error: 'Failed to fetch order' });
  }
});

// ── Clean up stale pending orders ────────────────────────
const cleanPendingOrders = async () => {
  try {
    await db.query(
      `UPDATE orders SET payment_status = 'failed'
       WHERE payment_status = 'pending'
         AND (payment_method IS NULL OR payment_method = 'razorpay')
         AND razorpay_payment_id IS NULL
         AND created_at < NOW() - INTERVAL '30 minutes'`
    );
    await db.query(
      `UPDATE orders SET payment_status = 'cancelled', cash_code = NULL
       WHERE payment_status = 'pending'
         AND payment_method IN ('cash', 'upi')
         AND created_at < NOW() - INTERVAL '15 minutes'`
    );
  } catch (e) {
    console.error('Clean pending orders error:', e.message);
  }
};
setInterval(cleanPendingOrders, 5 * 60 * 1000);
cleanPendingOrders();

module.exports = router;