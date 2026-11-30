import {
  addMemberToGroupHandler,
  claimMemberTokenHandler,
  createGroupHandler,
  getGroupHandler,
} from "@/controllers/group";
import { verifyGroupSecret } from "@/middleware/auth";
import { Router } from "express";

const groupRouter = Router();

// Create group — open (returns groupSecret + one-time claimTokens)
groupRouter.post('/', createGroupHandler);

// Get a single group — open read (no emails or secret exposed)
groupRouter.get('/:groupId', getGroupHandler);

// Add new member — requires groupSecret; refuses re-issuing for existing members
groupRouter.post('/:groupId/members', verifyGroupSecret, addMemberToGroupHandler);

// Exchange one-time public claimToken for a private rotating personToken
groupRouter.post('/:groupId/claim', verifyGroupSecret, claimMemberTokenHandler);

export default groupRouter;
