import { createPersonHandler, getGroupByPatientIdHandler, getPersonByIdHandler } from "@/controllers/user";
import {
  completeAccountLinkHandler,
  getDeviceApprovalStatusHandler,
  requestDeviceApprovalHandler,
} from "@/controllers/deviceAuth";
import { createUserSchema, validateBody, validateObjectIdParams } from "@/middleware/validate";
import { Router } from "express";

const userRouter = Router();

// Note: GET /users (global user directory) is intentionally disabled to prevent email enumeration.
userRouter.post('/', validateBody(createUserSchema), createPersonHandler);

// Account-level device sign-in approval & account-link completion (must precede /:personId)
userRouter.post('/device-auth/request', requestDeviceApprovalHandler);
userRouter.get('/device-auth/:requestId/status', validateObjectIdParams('requestId'), getDeviceApprovalStatusHandler);
userRouter.post('/device-auth/account-link/complete', completeAccountLinkHandler);

userRouter.get('/:personId', validateObjectIdParams('personId'), getPersonByIdHandler);

userRouter.get('/:patientID/groups', validateObjectIdParams('patientID'), getGroupByPatientIdHandler);

export default userRouter;
