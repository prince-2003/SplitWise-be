import { addMemberToGroupHandler, createGroupHandler } from "@/controllers/group";
import { Router } from "express";

const groupRouter = Router();

groupRouter.post('/', createGroupHandler);

groupRouter.post('/:groupId/members', addMemberToGroupHandler);

export default groupRouter;