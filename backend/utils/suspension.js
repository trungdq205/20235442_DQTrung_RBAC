const Suspension = require("../models/Suspension");

// Điều kiện tìm lần đình chỉ đang có hiệu lực tại thời điểm now
function activeSuspensionQuery(userId, now = new Date()) {
  return {
    user: userId,
    startsAt: { $lte: now },
    endsAt: { $gt: now },
    endedEarlyAt: null,
  };
}

// Tìm lần đình chỉ đang hiệu lực của 1 user
async function findActiveSuspension(userId, now = new Date()) {
  return Suspension.findOne(activeSuspensionQuery(userId, now))
    .populate("createdBy", "fullName email")
    .populate("endedEarlyBy", "fullName email");
}

// Map userId -> activeSuspension cho danh sách user (tránh N+1 query)
async function mapActiveSuspensions(userIds, now = new Date()) {
  if (!userIds.length) return new Map();
  const list = await Suspension.find({
    user: { $in: userIds },
    startsAt: { $lte: now },
    endsAt: { $gt: now },
    endedEarlyAt: null,
  })
    .populate("createdBy", "fullName email")
    .populate("endedEarlyBy", "fullName email");
  return new Map(list.map((s) => [String(s.user), s]));
}

// Định dạng thông báo khi tài khoản đang bị tạm đình chỉ
function formatSuspensionMessage(s) {
  const endsIso = new Date(s.endsAt).toISOString();
  return `Tài khoản đang bị tạm đình chỉ đến ${endsIso}. Lý do: ${s.reason}`;
}

module.exports = {
  activeSuspensionQuery,
  findActiveSuspension,
  mapActiveSuspensions,
  formatSuspensionMessage,
};
