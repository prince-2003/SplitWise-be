import { Schema, model, Document, Types } from "mongoose";
import type { Jwk } from "@/utils/crypto";

export interface IDeviceAuthRequest extends Document {
  createdAt?: Date;
  person: Types.ObjectId;
  kind: "approval" | "account_link" | "revocation";
  code?: string;
  failedCodeAttempts?: number;
  pollTokenHash?: string;
  tokenHash?: string;
  kid?: string;
  /** Why a revoked device was removed (kind "revocation"). */
  reason?: string;
  publicKeyJwk?: Jwk;
  deviceLabel: string;
  status: "pending" | "processing" | "approved" | "denied" | "completed" | "cancelled";
  approvedGroupSecrets?: { groupId: string; groupSecret: string }[];
  previousPollTokenHash?: string;
  expiresAt: Date;
}

const deviceAuthRequestSchema = new Schema<IDeviceAuthRequest>(
  {
    person: {
      type: Schema.Types.ObjectId,
      ref: "Person",
      required: true,
      index: true,
    },
    kind: {
      type: String,
      enum: ["approval", "account_link", "revocation"],
      required: true,
    },
    code: { type: String },
    failedCodeAttempts: { type: Number, default: 0 },
    pollTokenHash: { type: String },
    previousPollTokenHash: { type: String },
    tokenHash: { type: String, index: true },
    kid: { type: String },
    reason: { type: String },
    publicKeyJwk: { type: Schema.Types.Mixed },
    deviceLabel: { type: String, default: "Browser device" },
    status: {
      type: String,
      enum: ["pending", "processing", "approved", "denied", "completed", "cancelled"],
      default: "pending",
    },
    approvedGroupSecrets: [
      {
        groupId: { type: String, required: true },
        groupSecret: { type: String, required: true },
      },
    ],
    expiresAt: {
      type: Date,
      required: true,
      index: { expireAfterSeconds: 0 },
    },
  },
  { timestamps: true }
);

deviceAuthRequestSchema.index({ person: 1, kind: 1, status: 1, expiresAt: 1 });

export const DeviceAuthRequest = model<IDeviceAuthRequest>(
  "DeviceAuthRequest",
  deviceAuthRequestSchema
);
