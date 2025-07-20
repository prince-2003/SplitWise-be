import { createPersonHandler, getAllPeopleHandler, getGroupByPatientIdHandler, getPersonByIdHandler } from "@/controllers/user";
import { Router } from "express";

const userRouter = Router();

userRouter.get('/', getAllPeopleHandler);

userRouter.post('/', createPersonHandler);

userRouter.get('/:personId', getPersonByIdHandler);

userRouter.get('/:patientID/groups', getGroupByPatientIdHandler);

export default userRouter;