import { Schema, model, Document, Types } from "mongoose";

export interface IDeviceAuthRequest extends Document {
  person: Types.ObjectId;
  kind: "approval" | "account_link" | "revocation";
  code?: string;
  pollTokenHash?: string;
  tokenHash?: string;
  kid?: string;
  publicKeyJwk?: Record<string, any>;
  deviceLabel: string;
  status: "pending" | "approved" | "denied" | "completed";
  approvedGroupSecrets: { groupId: string; groupSecret: string }[];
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
    pollTokenHash: { type: String },
    tokenHash: { type: String, index: true },
    kid: { type: String },
    publicKeyJwk: { type: Schema.Types.Mixed },
    deviceLabel: { type: String, default: "Browser device" },
    status: {
      type: String,
      enum: ["pending", "approved", "denied", "completed"],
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

export const DeviceAuthRequest = model<IDeviceAuthRequest>(
  "DeviceAuthRequest",
  deviceAuthRequestSchema
);
