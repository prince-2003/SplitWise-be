import { createPersonHandler, getGroupByPatientIdHandler, getPersonByIdHandler } from "@/controllers/user";
import { createUserSchema, validateBody, validateObjectIdParams } from "@/middleware/validate";
import { Router } from "express";

const userRouter = Router();

// Note: GET /users (global user directory) is intentionally disabled to prevent email enumeration.
userRouter.post('/', validateBody(createUserSchema), createPersonHandler);

userRouter.get('/:personId', validateObjectIdParams('personId'), getPersonByIdHandler);

userRouter.get('/:patientID/groups', validateObjectIdParams('patientID'), getGroupByPatientIdHandler);

export default userRouter;
