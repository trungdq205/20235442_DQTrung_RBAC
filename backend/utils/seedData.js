const bcrypt = require("bcryptjs");
const Permission = require("../models/Permission");
const Role = require("../models/Role");
const User = require("../models/User");
const Suspension = require("../models/Suspension");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa, tạm đình chỉ người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem role và quyền của role"],
  ["roles:create", "Tạo role"],
  ["roles:update", "Sửa role, thay bộ quyền của role"],
  ["roles:delete", "Xóa role"],
  ["roles:assign", "Gán / gỡ role cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({
  code,
  resource: code.split(":")[0],
  action: code.split(":")[1],
  description,
}));

const ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền quản trị hệ thống",
    isSystem: true,
    permissions: PERMISSIONS.map((p) => p.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Quản lý người dùng và gán vai trò trong phạm vi quyền",
    isSystem: true,
    permissions: [
      "users:read",
      "users:create",
      "users:update",
      "roles:read",
      "roles:assign",
      "permissions:read",
    ],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    description: "Chỉ xem danh sách người dùng, vai trò và quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng thông thường, chỉ xem hồ sơ cá nhân",
    isSystem: true,
    permissions: [],
  },
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Vai trò tùy chỉnh hỗ trợ xem danh sách người dùng và vai trò",
    isSystem: false,
    permissions: ["users:read", "roles:read"],
  },
];

const USERS = [
  {
    email: "admin@sis.hust.edu.vn",
    fullName: "Nguyễn Quản Trị",
    phone: "+84901000001",
    password: "Admin@2026",
    status: "active",
    roles: ["super-admin"],
  },
  {
    email: "manager@sis.hust.edu.vn",
    fullName: "Trần Thị Thành Viên",
    phone: "+84901000002",
    password: "Manager@2026",
    status: "active",
    roles: ["user-manager"],
  },
  {
    email: "auditor@sis.hust.edu.vn",
    fullName: "Lê Kiểm Toán",
    phone: "+84901000003",
    password: "Auditor@2026",
    status: "active",
    roles: ["auditor"],
  },
  {
    email: "an.nguyen@sis.hust.edu.vn",
    fullName: "Nguyễn Văn An",
    phone: "+84912345678",
    password: "Member@2026",
    status: "active",
    roles: ["member"],
  },
  {
    email: "member2@sis.hust.edu.vn",
    fullName: "Phạm Minh Tuấn",
    phone: "+84912345679",
    password: "Member@2026",
    status: "active",
    roles: ["tro-giang"],
  },
  {
    email: "member3@sis.hust.edu.vn",
    fullName: "Hoàng Thị Lan",
    phone: null,
    password: "Member@2026",
    status: "active",
    roles: ["member"],
  },
  {
    email: "locked@sis.hust.edu.vn",
    fullName: "Đỗ Văn Khóa",
    phone: null,
    password: "Member@2026",
    status: "locked",
    roles: ["member"],
  },
];

async function runSeed() {
  await Promise.all([
    Permission.deleteMany({}),
    Role.deleteMany({}),
    User.deleteMany({}),
    Suspension.deleteMany({}),
  ]);
  await Promise.all([Permission.init(), Role.init(), User.init(), Suspension.init()]);

  await Permission.insertMany(PERMISSIONS);
  const roles = await Role.insertMany(ROLES);
  const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

  const createdUsers = {};
  for (const u of USERS) {
    const doc = await User.create({
      email: u.email,
      fullName: u.fullName,
      phone: u.phone ?? null,
      passwordHash: await bcrypt.hash(u.password, 10),
      status: u.status,
      roles: u.roles.map((code) => roleId[code]),
    });
    createdUsers[u.email] = doc;
  }

  // Tạo dữ liệu mẫu lịch sử đình chỉ để minh họa
  const now = Date.now();
  const admin = createdUsers["admin@sis.hust.edu.vn"];
  const manager = createdUsers["manager@sis.hust.edu.vn"];
  const member2 = createdUsers["member2@sis.hust.edu.vn"];
  const member3 = createdUsers["member3@sis.hust.edu.vn"];

  await Suspension.insertMany([
    {
      user: member2._id,
      startsAt: new Date(now - 7 * 24 * 3600 * 1000),
      endsAt: new Date(now - 6 * 24 * 3600 * 1000),
      reason: "Vi phạm quy định gửi yêu cầu hàng loạt (đã hết hạn tự động).",
      createdBy: manager._id,
    },
    {
      user: member2._id,
      startsAt: new Date(now - 3 * 24 * 3600 * 1000),
      endsAt: new Date(now - 1 * 24 * 3600 * 1000),
      reason: "Tạm đình chỉ để xác minh thông tin tài khoản.",
      createdBy: admin._id,
      endedEarlyAt: new Date(now - 2 * 24 * 3600 * 1000),
      endedEarlyBy: manager._id,
    },
    {
      user: member3._id,
      startsAt: new Date(now - 15 * 60 * 1000),
      endsAt: new Date(now + 2 * 3600 * 1000),
      reason: "Đăng nhập bất thường nhiều lần từ thiết bị lạ.",
      createdBy: manager._id,
    },
  ]);

  return {
    permissionsCount: PERMISSIONS.length,
    rolesCount: roles.length,
    usersCount: USERS.length,
  };
}

module.exports = { PERMISSIONS, ROLES, USERS, runSeed };
