const express = require("express");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");

const router = express.Router();
router.use(authenticate);

// GET /permissions — Danh mục quyền cố định
router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const filter = {};
  if (req.query.resource) {
    filter.resource = String(req.query.resource).trim();
  }
  const items = await Permission.find(filter).sort({ resource: 1, code: 1 });
  res.json({
    data: items.map((p) => ({
      code: p.code,
      resource: p.resource,
      action: p.action,
      description: p.description,
    })),
    meta: { totalItems: items.length },
  });
});

module.exports = router;
