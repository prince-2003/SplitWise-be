import { createPersonHandler, getGroupByPatientIdHandler } from "@/controllers/user";
import {
  completeAccountLinkHandler,
  getDeviceApprovalStatusHandler,
  requestDeviceApprovalHandler,
} from "@/controllers/deviceAuth";
import {
  accountLinkCompleteSchema,
  createUserSchema,
  deviceAuthRequestSchema,
  validateBody,
  validateObjectIdParams,
} from "@/middleware/validate";
import { Router } from "express";

const userRouter = Router();

// Note: GET /users and GET /users/:personId are intentionally disabled to prevent PII/balance enumeration.
userRouter.post('/', validateBody(createUserSchema), createPersonHandler);

// Account-level device sign-in approval & account-link completion (must precede parameterized routes)
userRouter.post('/device-auth/request', validateBody(deviceAuthRequestSchema), requestDeviceApprovalHandler);
userRouter.get('/device-auth/:requestId/status', validateObjectIdParams('requestId'), getDeviceApprovalStatusHandler);
userRouter.post('/device-auth/account-link/complete', validateBody(accountLinkCompleteSchema), completeAccountLinkHandler);

userRouter.get('/:patientID/groups', validateObjectIdParams('patientID'), getGroupByPatientIdHandler);

export default userRouter;
