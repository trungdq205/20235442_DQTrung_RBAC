process.env.MONGODB_URI = "memory";
process.env.JWT_SECRET = "test_jwt_secret_key_for_rbac_2026";
process.env.ACCESS_TOKEN_TTL = "3600";
process.env.CORS_ORIGINS = "http://localhost:5500,http://127.0.0.1:5500";

const assert = require("node:assert/strict");
const { app } = require("../server");
const { connectDatabase, disconnectDatabase } = require("../utils/db");

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let baseUrl = "";

async function apiReq(path, { method = "GET", token, body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  let payload;
  if (body !== undefined) {
    if (typeof body === "string") {
      payload = body;
      if (!reqHeaders["Content-Type"]) reqHeaders["Content-Type"] = "application/json";
    } else {
      payload = JSON.stringify(body);
      reqHeaders["Content-Type"] = "application/json";
    }
  }
  const res = await fetch(`${baseUrl}${path}`, { method, headers: reqHeaders, body: payload });
  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = text;
    }
  }
  return { status: res.status, headers: res.headers, json };
}

async function login(email, password) {
  const res = await apiReq("/auth/tokens", {
    method: "POST",
    body: { grantType: "password", email, password },
  });
  return res;
}

async function run() {
  await connectDatabase();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;

  try {
    // Login seeded users
    const adminLogin = await login("admin@sis.hust.edu.vn", "Admin@2026");
    assert.equal(adminLogin.status, 200);
    const adminToken = adminLogin.json.accessToken;

    const managerLogin = await login("manager@sis.hust.edu.vn", "Manager@2026");
    assert.equal(managerLogin.status, 200);
    const managerToken = managerLogin.json.accessToken;

    const auditorLogin = await login("auditor@sis.hust.edu.vn", "Auditor@2026");
    assert.equal(auditorLogin.status, 200);
    const auditorToken = auditorLogin.json.accessToken;

    const memberLogin = await login("an.nguyen@sis.hust.edu.vn", "Member@2026");
    assert.equal(memberLogin.status, 200);
    const memberToken = memberLogin.json.accessToken;

    // Seeded locked user -> 403 ACCOUNT_LOCKED
    const lockedLogin = await login("locked@sis.hust.edu.vn", "Member@2026");
    assert.equal(lockedLogin.status, 403);
    assert.equal(lockedLogin.json.error.code, "ACCOUNT_LOCKED");

    // Seeded suspended user -> 403 ACCOUNT_SUSPENDED
    const suspendedSeedLogin = await login("member3@sis.hust.edu.vn", "Member@2026");
    assert.equal(suspendedSeedLogin.status, 403);
    assert.equal(suspendedSeedLogin.json.error.code, "ACCOUNT_SUSPENDED");

    // Wrong password / unknown email -> same 401 message
    const badPass = await login("admin@sis.hust.edu.vn", "Wrong@123");
    const badEmail = await login("nobody@sis.hust.edu.vn", "Wrong@123");
    assert.equal(badPass.status, 401);
    assert.equal(badEmail.status, 401);
    assert.equal(badPass.json.error.message, badEmail.json.error.message);

    // Load roles
    const rolesRes = await apiReq("/roles?limit=100", { token: adminToken });
    assert.equal(rolesRes.status, 200);
    const roleMap = Object.fromEntries(rolesRes.json.data.map((r) => [r.code, r]));

    // T01: GET /users without token -> 401
    const t01 = await apiReq("/users");
    assert.equal(t01.status, 401);
    assert.equal(t01.json.error.code, "UNAUTHENTICATED");

    // T02: GET /users with member -> 403
    const t02 = await apiReq("/users", { token: memberToken });
    assert.equal(t02.status, 403);
    assert.equal(t02.json.error.code, "FORBIDDEN");

    // T03: paging & sort
    const t03 = await apiReq("/users?page=2&limit=3&sort=fullName", { token: auditorToken });
    assert.equal(t03.status, 200);
    assert.equal(t03.json.meta.page, 2);
    assert.equal(t03.json.meta.limit, 3);

    // T04: search & filter (including regex special char safety)
    const t04 = await apiReq("/users?q=nguyen&status=active", { token: auditorToken });
    assert.equal(t04.status, 200);
    assert.ok(t04.json.data.length >= 1);
    const regexSafety = await apiReq("/users?q=(((", { token: auditorToken });
    assert.equal(regexSafety.status, 200);

    // T05: invalid query
    const t05 = await apiReq("/users?limit=500", { token: auditorToken });
    assert.equal(t05.status, 400);
    assert.equal(t05.json.error.code, "INVALID_QUERY_PARAMETER");

    // T06: create user
    const t06 = await apiReq("/users", {
      method: "POST",
      token: managerToken,
      body: {
        email: "new.user@sis.hust.edu.vn",
        fullName: "Người Dùng Mới",
        phone: "+84988777666",
        password: "Init@2026",
      },
    });
    assert.equal(t06.status, 201);
    assert.ok(t06.headers.get("location").includes(t06.json.id));
    assert.equal(t06.json.passwordHash, undefined);
    const newUserId = t06.json.id;

    // T07: duplicate email
    const t07 = await apiReq("/users", {
      method: "POST",
      token: managerToken,
      body: {
        email: "new.user@sis.hust.edu.vn",
        fullName: "Trùng Email",
        password: "Init@2026",
      },
    });
    assert.equal(t07.status, 409);
    assert.equal(t07.json.error.code, "EMAIL_ALREADY_EXISTS");

    // T08: weak password
    const t08 = await apiReq("/users", {
      method: "POST",
      token: managerToken,
      body: { email: "weak@sis.hust.edu.vn", fullName: "Weak", password: "123" },
    });
    assert.equal(t08.status, 400);
    assert.equal(t08.json.error.details[0].issue, "WEAK_PASSWORD");

    // T09: privilege escalation on create
    const t09 = await apiReq("/users", {
      method: "POST",
      token: managerToken,
      body: {
        email: "esc@sis.hust.edu.vn",
        fullName: "Esc",
        password: "Init@2026",
        roleIds: [roleMap["super-admin"].id],
      },
    });
    assert.equal(t09.status, 403);
    assert.equal(t09.json.error.code, "PRIVILEGE_ESCALATION");

    // T10 & T11: PATCH user
    const t10 = await apiReq(`/users/${newUserId}`, {
      method: "PATCH",
      token: managerToken,
      body: { phone: "+84911222333" },
    });
    assert.equal(t10.status, 200);
    assert.equal(t10.json.phone, "+84911222333");
    assert.equal(t10.json.fullName, "Người Dùng Mới");

    const t11 = await apiReq(`/users/${newUserId}`, {
      method: "PATCH",
      token: managerToken,
      body: { roles: [] },
    });
    assert.equal(t11.status, 400);
    assert.equal(t11.json.error.details[0].issue, "FIELD_NOT_ALLOWED");

    // T12: self lock forbidden
    const managerMe = await apiReq("/me", { token: managerToken });
    const t12 = await apiReq(`/users/${managerMe.json.id}`, {
      method: "PATCH",
      token: managerToken,
      body: { status: "locked" },
    });
    assert.equal(t12.status, 403);
    assert.equal(t12.json.error.code, "SELF_ACTION_FORBIDDEN");

    // T13, T14, T15: role assign idempotency, escalation, immediate revocation
    const t13a = await apiReq(`/users/${newUserId}/roles/${roleMap["user-manager"].id}`, {
      method: "PUT",
      token: managerToken,
    });
    const t13b = await apiReq(`/users/${newUserId}/roles/${roleMap["user-manager"].id}`, {
      method: "PUT",
      token: managerToken,
    });
    assert.equal(t13a.status, 204);
    assert.equal(t13b.status, 204);

    const t14 = await apiReq(`/users/${newUserId}/roles/${roleMap["super-admin"].id}`, {
      method: "PUT",
      token: managerToken,
    });
    assert.equal(t14.status, 403);
    assert.equal(t14.json.error.code, "PRIVILEGE_ESCALATION");

    // T15: login as newUserId (has user-manager), verify GET /users works, admin removes role, verify 403 immediately
    const newUserLogin1 = await login("new.user@sis.hust.edu.vn", "Init@2026");
    assert.equal(newUserLogin1.status, 200);
    const newUserToken1 = newUserLogin1.json.accessToken;
    assert.equal((await apiReq("/users", { token: newUserToken1 })).status, 200);

    const removeRole = await apiReq(`/users/${newUserId}/roles/${roleMap["user-manager"].id}`, {
      method: "DELETE",
      token: adminToken,
    });
    assert.equal(removeRole.status, 204);
    assert.equal((await apiReq("/users", { token: newUserToken1 })).status, 403);

    // T18: invalid ObjectId -> 404
    const t18 = await apiReq("/users/abc", { token: adminToken });
    assert.equal(t18.status, 404);
    assert.equal(t18.json.error.code, "USER_NOT_FOUND");

    // T19, T20, T21, T22: roles
    const t19 = await apiReq("/roles", {
      method: "POST",
      token: adminToken,
      body: { code: "member", name: "Dup", permissions: [] },
    });
    assert.equal(t19.status, 409);
    assert.equal(t19.json.error.code, "ROLE_CODE_EXISTS");

    const t20 = await apiReq(`/roles/${roleMap["member"].id}/permissions`, {
      method: "PUT",
      token: adminToken,
      body: { permissions: ["users:read"] },
    });
    assert.equal(t20.status, 409);
    assert.equal(t20.json.error.code, "SYSTEM_ROLE_PROTECTED");

    const t21 = await apiReq(`/roles/${roleMap["tro-giang"].id}`, {
      method: "DELETE",
      token: adminToken,
    });
    assert.equal(t21.status, 409);
    assert.equal(t21.json.error.code, "ROLE_IN_USE");

    const t22 = await apiReq(`/roles/${roleMap["tro-giang"].id}/permissions`, {
      method: "PUT",
      token: adminToken,
      body: { permissions: ["users:fly"] },
    });
    assert.equal(t22.status, 400);
    assert.equal(t22.json.error.code, "PERMISSION_NOT_FOUND");

    // T23: BR-09 spoof header
    const t23 = await apiReq("/users", {
      token: memberToken,
      headers: { "X-User-Role": "admin" },
    });
    assert.equal(t23.status, 403);

    // T24: malformed JSON
    const t24 = await apiReq("/users", {
      method: "POST",
      token: managerToken,
      body: "{bad json",
    });
    assert.equal(t24.status, 400);
    assert.equal(t24.json.error.code, "MALFORMED_JSON");

    // Unknown GET endpoint -> JSON 404
    const notFoundRoute = await apiReq("/does-not-exist", { token: adminToken });
    assert.equal(notFoundRoute.status, 404);
    assert.equal(notFoundRoute.json.error.code, "ENDPOINT_NOT_FOUND");

    // =========================================================================
    // TEMPORARY SUSPENSION TESTS
    // =========================================================================

    // S1: Self-suspension forbidden (403 SELF_ACTION_FORBIDDEN)
    const s1 = await apiReq(`/users/${managerMe.json.id}/suspensions`, {
      method: "POST",
      token: managerToken,
      body: { endsAt: new Date(Date.now() + 60000).toISOString(), reason: "Self test" },
    });
    assert.equal(s1.status, 403);
    assert.equal(s1.json.error.code, "SELF_ACTION_FORBIDDEN");

    // S2: Reason is required (400 VALIDATION_ERROR)
    const s2 = await apiReq(`/users/${newUserId}/suspensions`, {
      method: "POST",
      token: managerToken,
      body: { endsAt: new Date(Date.now() + 60000).toISOString(), reason: "   " },
    });
    assert.equal(s2.status, 400);
    assert.equal(s2.json.error.code, "VALIDATION_ERROR");

    // S3: Last super-admin cannot be suspended immediately (409 LAST_SUPER_ADMIN)
    const adminMe = await apiReq("/me", { token: adminToken });
    // Give manager temporary check via super-admin trying? Wait: admin can't suspend self, let's test via another user with users:update
    const s3 = await apiReq(`/users/${adminMe.json.id}/suspensions`, {
      method: "POST",
      token: managerToken,
      body: { endsAt: new Date(Date.now() + 60000).toISOString(), reason: "Test last admin" },
    });
    assert.equal(s3.status, 409);
    assert.equal(s3.json.error.code, "LAST_SUPER_ADMIN");

    // S4: Auto-expiration & token invalidation during suspension!
    // User logs in BEFORE suspension
    const preLogin = await login("new.user@sis.hust.edu.vn", "Init@2026");
    assert.equal(preLogin.status, 200);
    const preToken = preLogin.json.accessToken;
    assert.equal((await apiReq("/me", { token: preToken })).status, 200);

    // Manager suspends newUserId for 1200ms
    const shortEnd = new Date(Date.now() + 1200).toISOString();
    const s4Create = await apiReq(`/users/${newUserId}/suspensions`, {
      method: "POST",
      token: managerToken,
      body: { endsAt: shortEnd, reason: "Đình chỉ ngắn để kiểm tra tự hết hạn" },
    });
    assert.equal(s4Create.status, 201);
    assert.equal(s4Create.json.status, "active");
    assert.equal(s4Create.json.createdBy.email, "manager@sis.hust.edu.vn");

    // User's status field remains "active" (different from status="locked"), while isSuspended=true
    const userDuring = await apiReq(`/users/${newUserId}`, { token: auditorToken });
    assert.equal(userDuring.status, 200);
    assert.equal(userDuring.json.status, "active");
    assert.equal(userDuring.json.isSuspended, true);

    // During suspension: login blocked (403 ACCOUNT_SUSPENDED) AND existing token invalidated (401)
    const loginDuring = await login("new.user@sis.hust.edu.vn", "Init@2026");
    assert.equal(loginDuring.status, 403);
    assert.equal(loginDuring.json.error.code, "ACCOUNT_SUSPENDED");

    const meDuring = await apiReq("/me", { token: preToken });
    assert.equal(meDuring.status, 401);

    // Wait for automatic expiration without anyone touching the account
    await sleep(1400);

    const userAfter = await apiReq(`/users/${newUserId}`, { token: auditorToken });
    assert.equal(userAfter.status, 200);
    assert.equal(userAfter.json.isSuspended, false);
    assert.equal(userAfter.json.activeSuspension, null);

    // Old pre-suspension token stays invalidated
    const oldTokenAfter = await apiReq("/me", { token: preToken });
    assert.equal(oldTokenAfter.status, 401);

    // User can log in automatically now!
    const loginAfter = await login("new.user@sis.hust.edu.vn", "Init@2026");
    assert.equal(loginAfter.status, 200);
    const postToken = loginAfter.json.accessToken;
    assert.equal((await apiReq("/me", { token: postToken })).status, 200);

    // S5: Early termination & overlapping prevention
    const longEnd = new Date(Date.now() + 3600 * 1000).toISOString();
    const s5Create = await apiReq(`/users/${newUserId}/suspensions`, {
      method: "POST",
      token: managerToken,
      body: { endsAt: longEnd, reason: "Kiểm tra kết thúc sớm" },
    });
    assert.equal(s5Create.status, 201);
    const sid = s5Create.json.id;

    // Overlapping suspension -> 409 SUSPENSION_OVERLAP
    const overlapRes = await apiReq(`/users/${newUserId}/suspensions`, {
      method: "POST",
      token: adminToken,
      body: { endsAt: new Date(Date.now() + 7200 * 1000).toISOString(), reason: "Chồng lấn" },
    });
    assert.equal(overlapRes.status, 409);
    assert.equal(overlapRes.json.error.code, "SUSPENSION_OVERLAP");

    // Token postToken is now invalidated
    assert.equal((await apiReq("/me", { token: postToken })).status, 401);
    assert.equal((await login("new.user@sis.hust.edu.vn", "Init@2026")).status, 403);

    // Admin ends suspension early
    const endRes = await apiReq(`/users/${newUserId}/suspensions/${sid}/end`, {
      method: "POST",
      token: adminToken,
    });
    assert.equal(endRes.status, 200);
    assert.equal(endRes.json.status, "ended_early");
    assert.equal(endRes.json.endedEarlyBy.email, "admin@sis.hust.edu.vn");
    assert.ok(endRes.json.endedEarlyAt);

    // Ending again -> 409 SUSPENSION_ALREADY_ENDED
    const endAgain = await apiReq(`/users/${newUserId}/suspensions/${sid}/end`, {
      method: "POST",
      token: adminToken,
    });
    assert.equal(endAgain.status, 409);
    assert.equal(endAgain.json.error.code, "SUSPENSION_ALREADY_ENDED");

    // User can log in immediately after early termination
    const loginAfterEarlyEnd = await login("new.user@sis.hust.edu.vn", "Init@2026");
    assert.equal(loginAfterEarlyEnd.status, 200);

    // S6: Suspension history visible to auditor, forbidden to member
    const histAuditor = await apiReq(`/users/${newUserId}/suspensions`, { token: auditorToken });
    assert.equal(histAuditor.status, 200);
    assert.equal(histAuditor.json.meta.totalItems, 2);
    assert.equal(histAuditor.json.data[0].status, "ended_early");
    assert.equal(histAuditor.json.data[1].status, "expired");

    const histMember = await apiReq(`/users/${newUserId}/suspensions`, { token: memberToken });
    assert.equal(histMember.status, 403);

    // S7: Future scheduled suspension revokes pre-existing token once startsAt arrives
    const schedTokenRes = await login("new.user@sis.hust.edu.vn", "Init@2026");
    const schedToken = schedTokenRes.json.accessToken;
    const schedStart = new Date(Date.now() + 500).toISOString();
    const schedEnd = new Date(Date.now() + 5000).toISOString();
    const schedCreate = await apiReq(`/users/${newUserId}/suspensions`, {
      method: "POST",
      token: managerToken,
      body: { startsAt: schedStart, endsAt: schedEnd, reason: "Đình chỉ hẹn giờ" },
    });
    assert.equal(schedCreate.status, 201);
    assert.equal(schedCreate.json.status, "scheduled");

    // Before startsAt, token still works
    assert.equal((await apiReq("/me", { token: schedToken })).status, 200);

    // Wait past startsAt
    await sleep(650);
    assert.equal((await apiReq("/me", { token: schedToken })).status, 401);
    assert.equal((await login("new.user@sis.hust.edu.vn", "Init@2026")).status, 403);

    // T16 & T17: soft delete
    const t16 = await apiReq(`/users/${newUserId}`, { method: "DELETE", token: managerToken });
    assert.equal(t16.status, 403);
    const t17 = await apiReq(`/users/${newUserId}`, { method: "DELETE", token: adminToken });
    assert.equal(t17.status, 204);
    assert.equal((await apiReq(`/users/${newUserId}`, { token: adminToken })).status, 404);
    assert.equal((await login("new.user@sis.hust.edu.vn", "Init@2026")).status, 401);

    console.log("ALL TESTS PASSED (RBAC T01-T24 + Suspension S1-S7)");
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await disconnectDatabase();
  }
}

(async () => {
  try {
    await run();
  } catch (err) {
    console.error("TEST FAILED:", err);
    process.exit(1);
  }
})();
