const Role = require("../models/Role");
const User = require("../models/User");
const Suspension = require("../models/Suspension");

// Những quyền trong danh sách mà người gọi KHÔNG có (dùng chống leo thang đặc quyền)
const missingPermissions = (codes, myPermissions) =>
  [...new Set(codes)].filter((c) => !myPermissions.has(c));

// user có phải super-admin active (và không bị đình chỉ) cuối cùng không
async function isLastSuperAdmin(user) {
  const sa = await Role.findOne({ code: "super-admin" });
  if (!sa || !user.roles.some((r) => String(r._id || r) === String(sa._id))) return false;

  const now = new Date();
  const suspendedUserIds = await Suspension.distinct("user", {
    startsAt: { $lte: now },
    endsAt: { $gt: now },
    endedEarlyAt: null,
  });

  const others = await User.countDocuments({
    _id: { $ne: user._id, $nin: suspendedUserIds },
    status: "active",
    roles: sa._id,
  });
  return others === 0;
}

module.exports = { missingPermissions, isLastSuperAdmin };
