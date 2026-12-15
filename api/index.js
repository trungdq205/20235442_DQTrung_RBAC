const mongoose = require("mongoose");
const { app } = require("../backend/server");
const { connectDatabase } = require("../backend/utils/db");

let dbPromise = null;

async function ensureDatabase() {
  if (mongoose.connection.readyState === 1) return;
  if (!dbPromise) {
    dbPromise = (async () => {
      try {
        await connectDatabase();
      } catch (err) {
        dbPromise = null;
        throw err;
      }
    })();
  }
  await dbPromise;
}

module.exports = async (req, res) => {
  try {
    await ensureDatabase();
  } catch (err) {
    console.error("Database connection error:", err.message);
    return res.status(500).json({
      error: {
        code: "DATABASE_ERROR",
        message:
          "Không thể kết nối cơ sở dữ liệu. Vui lòng cấu hình biến môi trường MONGODB_URI trên Vercel.",
      },
    });
  }
  return app(req, res);
};
