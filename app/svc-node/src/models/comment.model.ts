import mongoose, { Schema, type InferSchemaType } from 'mongoose';

const commentSchema = new Schema(
  {
    ticketId: { type: Number, required: true, index: true, min: 1 },
    author:   { type: String, required: true, maxlength: 256 },
    body:     { type: String, required: true, maxlength: 2000 },
    createdAt:{ type: Date, default: Date.now, index: true }
  },
  { versionKey: false }
);

commentSchema.index({ ticketId: 1, createdAt: -1 });

export type CommentDoc = InferSchemaType<typeof commentSchema>;
export const Comment = mongoose.model('Comment', commentSchema);
