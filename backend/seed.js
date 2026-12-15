require("dotenv").config();
const mongoose = require("mongoose");
const { runSeed } = require("./utils/seedData");

(async () => {
  try {
    const uri = (process.env.MONGODB_URI || "").trim();
    if (!uri || uri === "memory") {
      console.error(
        "MONGODB_URI đang để 'memory' hoặc trống. Khi chạy memory mode, server tự seed khi khởi động."
      );
      process.exit(1);
    }
    await mongoose.connect(uri);
    const res = await runSeed();
    console.log(
      `Đã tạo ${res.permissionsCount} quyền, ${res.rolesCount} role, ${res.usersCount} người dùng.`
    );
    await mongoose.disconnect();
  } catch (err) {
    console.error("Seed error:", err);
    process.exit(1);
  }
})();
