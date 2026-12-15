const express = require('express');
const { requireAuth, requireRole } = require('./auth');
const Order = require('./order');
const Shop = require('./shop');
const Product = require('./product');

const app = express();
app.use(express.json());

app.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  res.json(order);
});

app.get('/orders/:id/receipt', requireAuth, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, userId: req.user.id });
  res.json({ total: order.total });
});

app.put('/shops/:shopId/products/:productId', requireAuth, async (req, res) => {
  const shop = await Shop.findById(req.params.shopId);
  if (shop.ownerId !== req.user.id) return res.status(403).end();
  const product = await Product.findOneAndUpdate({ _id: req.params.productId, shopId: shop.id }, req.body);
  res.json(product);
});

app.post('/shops/:id/suspend', requireAuth, requireRole('admin'), async (req, res) => {
  await Shop.updateOne({ _id: req.params.id }, { suspended: true });
  res.end();
});

app.put('/shops/:id/plan', requireAuth, requireRole('admin'), async (req, res) => {
  await Shop.updateOne({ _id: req.params.id }, { plan: req.body.plan });
  res.end();
});

app.delete('/shops/:id', requireAuth, requireRole('admin'), async (req, res) => {
  await Shop.deleteOne({ _id: req.params.id });
  res.end();
});

app.listen(3000);
