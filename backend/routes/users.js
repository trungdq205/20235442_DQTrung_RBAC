const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const Suspension = require("../models/Suspension");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  userView,
  roleSummary,
  suspensionView,
} = require("../utils/http");
const { findActiveSuspension, mapActiveSuspensions } = require("../utils/suspension");

const router = express.Router();
router.use(authenticate); // mọi endpoint dưới đây đều cần đăng nhập

const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;

// Middleware nạp user theo :userId (bỏ qua user đã xóa mềm)
async function loadUser(req, res, next) {
  const { userId } = req.params;
  const user = isObjectId(userId)
    ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
    : null;
  if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  req.target = user;
  next();
}

// Middleware nạp role theo :roleId
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

// GET /users — Danh sách người dùng (tìm kiếm, lọc, phân trang)
router.get("/", requirePermission("users:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(
    q.sort || "-createdAt",
    ["fullName", "email", "createdAt", "lastLoginAt"],
    details
  );

  if (q.status !== undefined && q.status !== "" && !["active", "locked"].includes(q.status)) {
    details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (q.roleId !== undefined && q.roleId !== "" && !isObjectId(q.roleId)) {
    details.push(detail("roleId", "INVALID_VALUE", "roleId không hợp lệ."));
  }
  if (q.q !== undefined && q.q !== "" && String(q.q).trim().length < 2) {
    details.push(detail("q", "INVALID_VALUE", "Từ khóa tìm kiếm phải có ít nhất 2 ký tự."));
  }
  if (q.suspended !== undefined && q.suspended !== "" && !["true", "false"].includes(q.suspended)) {
    details.push(detail("suspended", "INVALID_VALUE", "suspended phải là true hoặc false."));
  }

  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const now = new Date();
  const filter = { status: q.status || { $ne: "deleted" } };
  if (q.roleId) filter.roles = q.roleId;
  if (q.q && String(q.q).trim().length >= 2) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ fullName: re }, { email: re }];
  }

  if (q.suspended === "true" || q.suspended === "false") {
    const suspendedIds = await Suspension.distinct("user", {
      startsAt: { $lte: now },
      endsAt: { $gt: now },
      endedEarlyAt: null,
    });
    filter._id = q.suspended === "true" ? { $in: suspendedIds } : { $nin: suspendedIds };
  }

  const [items, totalItems] = await Promise.all([
    User.find(filter)
      .sort({ ...sort, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("roles"),
    User.countDocuments(filter),
  ]);

  const suspMap = await mapActiveSuspensions(
    items.map((u) => u._id),
    now
  );

  res.json({
    data: items.map((u) => userView(u, suspMap.get(String(u._id)) || null, now)),
    meta: pageMeta(page, limit, totalItems),
  });
});

// POST /users — Tạo người dùng
router.post("/", requirePermission("users:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]);

  if (!body.password || typeof body.password !== "string") {
    details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
  } else if (!PASSWORD_RE.test(body.password)) {
    details.push(
      detail(
        "password",
        "WEAK_PASSWORD",
        "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."
      )
    );
  }

  if (body.roleIds !== undefined) {
    if (!Array.isArray(body.roleIds) || !body.roleIds.every((id) => typeof id === "string" && isObjectId(id))) {
      details.push(detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng ObjectId hợp lệ."));
    }
  }

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  let roles = [];
  const roleIds = [...new Set(body.roleIds || [])];
  if (roleIds.length) {
    if (!req.permissions.has("roles:assign")) {
      return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");
    }
    roles = await Role.find({ _id: { $in: roleIds } });
    if (roles.length !== roleIds.length) {
      return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
    }
    const missing = missingPermissions(
      roles.flatMap((r) => r.permissions),
      req.permissions
    );
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò chứa quyền bạn không có: ${missing.join(", ")}.`
      );
    }
  } else {
    roles = await Role.find({ code: "member" });
  }

  if (body.email && (await User.exists({ email: String(body.email).trim().toLowerCase() }))) {
    return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
  }

  const normalizedPhone =
    body.phone === undefined || body.phone === null || String(body.phone).trim() === ""
      ? null
      : String(body.phone).trim();

  const user = await User.create({
    email: body.email,
    fullName: body.fullName,
    phone: normalizedPhone,
    passwordHash: await bcrypt.hash(body.password, 10),
    roles: roles.map((r) => r._id),
  });
  await user.populate("roles");
  res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});

// GET /users/:userId — Chi tiết người dùng
router.get("/:userId", requirePermission("users:read"), loadUser, async (req, res) => {
  const now = new Date();
  const activeSuspension = await findActiveSuspension(req.target._id, now);
  res.json(userView(req.target, activeSuspension, now));
});

// PATCH /users/:userId — Cập nhật một phần, khóa/mở khóa
router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["fullName", "phone", "email", "status"]);

  if ("status" in body && !["active", "locked"].includes(body.status)) {
    details.push(detail("status", "INVALID_VALUE", "status chỉ nhận active hoặc locked."));
  }
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const user = req.target;
  const locking = body.status === "locked" && user.status !== "locked";

  if (body.status === "locked" && String(user._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự khóa tài khoản của chính mình.");
  }

  if (locking && (await isLastSuperAdmin(user))) {
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể khóa super-admin hoạt động cuối cùng.");
  }

  if ("email" in body) {
    const normalizedEmail = String(body.email || "").trim().toLowerCase();
    if (normalizedEmail && (await User.exists({ email: normalizedEmail, _id: { $ne: user._id } }))) {
      return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    }
    user.email = body.email;
  }

  if ("fullName" in body) user.fullName = body.fullName;
  if ("phone" in body) {
    user.phone =
      body.phone === null || String(body.phone).trim() === "" ? null : String(body.phone).trim();
  }
  if ("status" in body) user.status = body.status;

  await user.save();
  if (locking) {
    await User.updateOne({ _id: user._id }, { $inc: { tokenVersion: 1 } });
  }

  const now = new Date();
  const activeSuspension = await findActiveSuspension(user._id, now);
  res.json(userView(user, activeSuspension, now));
});

// DELETE /users/:userId — Xóa mềm
router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => {
  const user = req.target;
  if (String(user._id) === String(req.user._id)) {
    return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự xóa tài khoản của chính mình.");
  }
  if (await isLastSuperAdmin(user)) {
    return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể xóa super-admin hoạt động cuối cùng.");
  }

  user.status = "deleted";
  await user.save();
  await User.updateOne({ _id: user._id }, { $inc: { tokenVersion: 1 } });
  res.status(204).end();
});

// GET /users/:userId/roles — Vai trò của người dùng
router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => {
  const roles = (req.target.roles || []).filter((r) => r && r.code).map(roleSummary);
  res.json({ data: roles, meta: { totalItems: roles.length } });
});

// PUT /users/:userId/roles/:roleId — Gán vai trò (idempotent)
router.put(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }
    await User.updateOne({ _id: req.target._id }, { $addToSet: { roles: req.role._id } });
    res.status(204).end();
  }
);

// DELETE /users/:userId/roles/:roleId — Gỡ vai trò (idempotent)
router.delete(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    if (String(req.target._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò của chính mình.");
    }

    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gỡ role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    const userHasRole = req.target.roles.some((r) => String(r._id || r) === String(req.role._id));
    if (userHasRole && req.role.code === "super-admin" && (await isLastSuperAdmin(req.target))) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể gỡ vai trò super-admin khỏi super-admin hoạt động cuối cùng."
      );
    }

    await User.updateOne({ _id: req.target._id }, { $pull: { roles: req.role._id } });
    res.status(204).end();
  }
);

// =========================================================================
// CHỨC NĂNG TẠM ĐÌNH CHỈ TÀI KHOẢN (TEMPORARY SUSPENSIONS)
// =========================================================================

// GET /users/:userId/suspensions — Lịch sử các lần đình chỉ của người dùng
router.get("/:userId/suspensions", requirePermission("users:read"), loadUser, async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const allowedStatus = ["active", "scheduled", "expired", "ended_early"];

  if (q.status !== undefined && q.status !== "" && !allowedStatus.includes(q.status)) {
    details.push(
      detail("status", "INVALID_VALUE", `status phải thuộc: ${allowedStatus.join(", ")}.`)
    );
  }
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const now = new Date();
  const filter = { user: req.target._id };
  if (q.status === "ended_early") {
    filter.endedEarlyAt = { $ne: null };
  } else if (q.status === "scheduled") {
    filter.endedEarlyAt = null;
    filter.startsAt = { $gt: now };
  } else if (q.status === "active") {
    filter.endedEarlyAt = null;
    filter.startsAt = { $lte: now };
    filter.endsAt = { $gt: now };
  } else if (q.status === "expired") {
    filter.endedEarlyAt = null;
    filter.endsAt = { $lte: now };
  }

  const [items, totalItems] = await Promise.all([
    Suspension.find(filter)
      .sort({ startsAt: -1, createdAt: -1, _id: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .populate("createdBy", "fullName email")
      .populate("endedEarlyBy", "fullName email"),
    Suspension.countDocuments(filter),
  ]);

  res.json({
    data: items.map((s) => suspensionView(s, now)),
    meta: pageMeta(page, limit, totalItems),
  });
});

// POST /users/:userId/suspensions — Tạo lần tạm đình chỉ mới
router.post("/:userId/suspensions", requirePermission("users:update"), loadUser, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["startsAt", "endsAt", "reason"]);

  if (String(req.target._id) === String(req.user._id)) {
    return fail(
      res,
      403,
      "SELF_ACTION_FORBIDDEN",
      "Không thể tự tạm đình chỉ tài khoản của chính mình."
    );
  }

  const now = new Date();
  let startsAt = now;
  if (body.startsAt !== undefined && body.startsAt !== null && body.startsAt !== "") {
    startsAt = new Date(body.startsAt);
    if (Number.isNaN(startsAt.getTime())) {
      details.push(detail("startsAt", "INVALID_VALUE", "Thời điểm bắt đầu không hợp lệ (ISO 8601)."));
    }
  }

  let endsAt = null;
  if (body.endsAt === undefined || body.endsAt === null || body.endsAt === "") {
    details.push(detail("endsAt", "REQUIRED", "Thời điểm kết thúc không được để trống."));
  } else {
    endsAt = new Date(body.endsAt);
    if (Number.isNaN(endsAt.getTime())) {
      details.push(detail("endsAt", "INVALID_VALUE", "Thời điểm kết thúc không hợp lệ (ISO 8601)."));
    } else {
      if (!Number.isNaN(startsAt.getTime()) && endsAt <= startsAt) {
        details.push(
          detail("endsAt", "INVALID_RANGE", "Thời điểm kết thúc phải sau thời điểm bắt đầu.")
        );
      }
      if (endsAt <= now) {
        details.push(
          detail("endsAt", "INVALID_RANGE", "Thời điểm kết thúc phải nằm ở tương lai.")
        );
      }
    }
  }

  const reason = typeof body.reason === "string" ? body.reason.trim() : "";
  if (!reason) {
    details.push(detail("reason", "REQUIRED", "Lý do tạm đình chỉ là bắt buộc."));
  } else if (reason.length < 2 || reason.length > 500) {
    details.push(detail("reason", "INVALID_VALUE", "Lý do tạm đình chỉ phải từ 2 đến 500 ký tự."));
  }

  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  // Bảo vệ super-admin hoạt động cuối cùng nếu đình chỉ có hiệu lực ngay
  if (startsAt <= now && (await isLastSuperAdmin(req.target))) {
    return fail(
      res,
      409,
      "LAST_SUPER_ADMIN",
      "Không thể tạm đình chỉ super-admin hoạt động cuối cùng."
    );
  }

  // Không cho phép tạo đình chỉ chồng lấn với một lần đình chỉ chưa kết thúc
  const overlap = await Suspension.findOne({
    user: req.target._id,
    endedEarlyAt: null,
    startsAt: { $lt: endsAt },
    endsAt: { $gt: startsAt },
  });
  if (overlap) {
    return fail(
      res,
      409,
      "SUSPENSION_OVERLAP",
      "Người dùng đang có lần tạm đình chỉ trùng khoảng thời gian này."
    );
  }

  const suspension = await Suspension.create({
    user: req.target._id,
    startsAt,
    endsAt,
    reason,
    createdBy: req.user._id,
  });

  // Nếu đình chỉ có hiệu lực ngay, vô hiệu hóa ngay mọi token đang tồn tại
  if (startsAt <= now) {
    await User.updateOne({ _id: req.target._id }, { $inc: { tokenVersion: 1 } });
  }

  await suspension.populate("createdBy", "fullName email");
  res
    .status(201)
    .location(`${req.baseUrl}/${req.target._id}/suspensions/${suspension._id}`)
    .json(suspensionView(suspension, now));
});

// POST /users/:userId/suspensions/:suspensionId/end — Kết thúc sớm một lần đình chỉ
router.post(
  "/:userId/suspensions/:suspensionId/end",
  requirePermission("users:update"),
  loadUser,
  async (req, res) => {
    const details = notAllowedFields(req.body || {}, []);
    if (details.length) {
      return fail(res, 400, "VALIDATION_ERROR", "Endpoint này không nhận trường dữ liệu nào.", details);
    }

    if (String(req.target._id) === String(req.user._id)) {
      return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Không thể tự thao tác trên chính mình.");
    }

    const { suspensionId } = req.params;
    const suspension = isObjectId(suspensionId)
      ? await Suspension.findOne({ _id: suspensionId, user: req.target._id })
      : null;

    if (!suspension) {
      return fail(res, 404, "SUSPENSION_NOT_FOUND", "Không tìm thấy lần tạm đình chỉ.");
    }

    const now = new Date();
    if (suspension.endedEarlyAt) {
      return fail(
        res,
        409,
        "SUSPENSION_ALREADY_ENDED",
        "Lần tạm đình chỉ này đã được kết thúc sớm trước đó."
      );
    }
    if (new Date(suspension.endsAt) <= now) {
      return fail(
        res,
        409,
        "SUSPENSION_ALREADY_EXPIRED",
        "Lần tạm đình chỉ này đã hết thời hạn."
      );
    }

    suspension.endedEarlyAt = now;
    suspension.endedEarlyBy = req.user._id;
    await suspension.save();
    await suspension.populate([
      { path: "createdBy", select: "fullName email" },
      { path: "endedEarlyBy", select: "fullName email" },
    ]);

    res.json(suspensionView(suspension, now));
  }
);

module.exports = router;
