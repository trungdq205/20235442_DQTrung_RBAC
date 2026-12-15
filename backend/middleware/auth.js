const jwt = require("jsonwebtoken");
const User = require("../models/User");
const Suspension = require("../models/Suspension");
const { fail } = require("../utils/http");
const { findActiveSuspension, formatSuspensionMessage } = require("../utils/suspension");

// Xác thực: đọc Bearer token, kiểm tra chữ ký, kiểm tra khóa/đình chỉ, nạp user và quyền hiệu lực
async function authenticate(req, res, next) {
  const match = (req.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return fail(res, 401, "UNAUTHENTICATED", "Thiếu access token. Gửi header Authorization: Bearer <token>.");
  }

  let payload;
  try {
    payload = jwt.verify(match[1], process.env.JWT_SECRET);
  } catch (err) {
    return err.name === "TokenExpiredError"
      ? fail(res, 401, "TOKEN_EXPIRED", "Access token đã hết hạn. Vui lòng đăng nhập lại.")
      : fail(res, 401, "INVALID_TOKEN", "Access token không hợp lệ.");
  }

  const user = await User.findById(payload.sub).select("+tokenVersion").populate("roles");
  if (!user || user.status !== "active") {
    return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  }

  if (typeof payload.tv === "number" && payload.tv !== (user.tokenVersion ?? 0)) {
    return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  }

  const now = new Date();
  const activeSuspension = await findActiveSuspension(user._id, now);
  if (activeSuspension) {
    return fail(
      res,
      401,
      "ACCOUNT_SUSPENDED",
      `${formatSuspensionMessage(activeSuspension)} Phiên đăng nhập không còn hiệu lực.`
    );
  }

  // Nếu có lần đình chỉ được lên lịch từ trước và đã bắt đầu sau thời điểm cấp token -> thu hồi token đó
  const tokenIssuedAtMs = typeof payload.iatMs === "number" ? payload.iatMs : (payload.iat || 0) * 1000;
  const startedAfterToken = await Suspension.find({
    user: user._id,
    startsAt: { $lte: now, $gt: new Date(tokenIssuedAtMs) },
  })
    .select("startsAt endedEarlyAt")
    .lean();

  if (startedAfterToken.some((s) => !s.endedEarlyAt || new Date(s.endedEarlyAt) > new Date(s.startsAt))) {
    return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập đã bị thu hồi do tài khoản từng bị tạm đình chỉ.");
  }

  // Quyền hiệu lực = HỢP các permission của mọi role, tra lại ở MỖI request (BR-07)
  req.user = user;
  req.permissions = new Set(user.roles.flatMap((r) => r.permissions));
  next();
}

// Phân quyền: endpoint khai báo PERMISSION cần có, không so sánh tên role (BR-09)
function requirePermission(...codes) {
  return (req, res, next) => {
    const missing = codes.filter((c) => !req.permissions.has(c));
    if (missing.length) {
      return fail(
        res,
        403,
        "FORBIDDEN",
        `Bạn không có quyền thực hiện thao tác này (cần: ${missing.join(", ")}).`
      );
    }
    next();
  };
}

module.exports = { authenticate, requirePermission };
