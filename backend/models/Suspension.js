const mongoose = require("mongoose");

const suspensionSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    startsAt: {
      type: Date,
      required: [true, "Thời điểm bắt đầu đình chỉ không được để trống"],
    },
    endsAt: {
      type: Date,
      required: [true, "Thời điểm kết thúc đình chỉ không được để trống"],
    },
    reason: {
      type: String,
      required: [true, "Lý do đình chỉ không được để trống"],
      trim: true,
      minlength: [2, "Lý do đình chỉ phải có ít nhất 2 ký tự"],
      maxlength: [500, "Lý do đình chỉ tối đa 500 ký tự"],
    },
    createdBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },
    endedEarlyAt: {
      type: Date,
      default: null,
    },
    endedEarlyBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      default: null,
    },
  },
  { timestamps: true }
);

suspensionSchema.index({ user: 1, startsAt: -1, endsAt: -1 });

module.exports = mongoose.model("Suspension", suspensionSchema);
