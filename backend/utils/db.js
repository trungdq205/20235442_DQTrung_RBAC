const mongoose = require("mongoose");
const Permission = require("../models/Permission");
const { runSeed } = require("./seedData");

let memoryServer = null;

async function connectDatabase() {
  const uri = (process.env.MONGODB_URI || "").trim();
  if (!uri || uri === "memory") {
    if (process.env.VERCEL) {
      throw new Error("MONGODB_URI chưa được cấu hình trên Vercel.");
    }
    const { MongoMemoryServer } = require("mongodb-memory-server");
    memoryServer = await MongoMemoryServer.create();
    const memUri = memoryServer.getUri("it4409_rbac");
    await mongoose.connect(memUri);
    const permCount = await Permission.countDocuments();
    if (permCount === 0) {
      await runSeed();
    }
    return { mode: "memory", uri: memUri };
  }

  await mongoose.connect(uri);
  return { mode: "external", uri };
}

async function disconnectDatabase() {
  await mongoose.disconnect();
  if (memoryServer) {
    await memoryServer.stop();
    memoryServer = null;
  }
}

module.exports = { connectDatabase, disconnectDatabase };
