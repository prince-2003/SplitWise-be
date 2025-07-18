import { createPersonHandler, getAllPeopleHandler, getPersonByIdHandler } from "@/controllers/user";
import { Router } from "express";

const userRouter = Router();

userRouter.get('/', getAllPeopleHandler);

userRouter.post('/', createPersonHandler);

userRouter.get('/:personId', getPersonByIdHandler);

export default userRouter;