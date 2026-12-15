# Fullstack RBAC & Tạm đình chỉ tài khoản

Ứng dụng Fullstack quản lý người dùng và phân quyền theo vai trò (RBAC) với Express + Mongoose + React, bổ sung đầy đủ chức năng **tạm đình chỉ tài khoản**.

## Cấu trúc thư mục

- `backend/` — REST API (`/api/v1`) dùng Express 5, Mongoose, JWT, bcryptjs
- `frontend/index.html` — Giao diện React 18 + Axios (CDN)
- `postman_collection.json` — Bộ kiểm thử Postman T01–T24 + kiểm thử tạm đình chỉ T25–T34

## Chạy Backend

```bash
cd backend
npm install
npm start
```

Mặc định `.env` cấu hình `MONGODB_URI=memory` (chạy MongoDB in-memory và tự seed dữ liệu mẫu khi khởi động để kiểm thử ngay).  
Để kết nối MongoDB thật (Atlas hoặc local), sửa `MONGODB_URI` trong `backend/.env` và chạy `node seed.js`.

## Chạy Frontend

Mở `frontend/index.html` qua HTTP server (ví dụ VS Code Live Server hoặc `npx serve frontend -l 5500` hoặc `python -m http.server 5500 -d frontend`), sau đó truy cập `http://localhost:5500` (hoặc `http://127.0.0.1:5500`).

## Tài khoản mẫu sau khi seed

| Vai trò | Email | Mật khẩu |
|---|---|---|
| `super-admin` | `admin@sis.hust.edu.vn` | `Admin@2026` |
| `user-manager` | `manager@sis.hust.edu.vn` | `Manager@2026` |
| `auditor` | `auditor@sis.hust.edu.vn` | `Auditor@2026` |
| `member` | `an.nguyen@sis.hust.edu.vn` | `Member@2026` |
| `member` (đang bị tạm đình chỉ) | `member3@sis.hust.edu.vn` | `Member@2026` |
| `member` (đã bị khóa `locked`) | `locked@sis.hust.edu.vn` | `Member@2026` |

## API Tạm đình chỉ tài khoản

- `GET /api/v1/users/:userId/suspensions` (`users:read`) — Xem lịch sử các lần đình chỉ của người dùng (lọc theo `status`, phân trang).
- `POST /api/v1/users/:userId/suspensions` (`users:update`) — Tạo lần đình chỉ mới (`startsAt`, `endsAt`, `reason` bắt buộc; ghi nhận `createdBy` từ token). Tự động hết hạn khi qua `endsAt`, vô hiệu hóa ngay token đang có.
- `POST /api/v1/users/:userId/suspensions/:suspensionId/end` (`users:update`) — Kết thúc sớm một lần đình chỉ (ghi nhận `endedEarlyBy` và `endedEarlyAt`).
