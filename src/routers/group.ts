import { addMemberToGroupHandler, createGroupHandler,  } from "@/controllers/group";
import { Router } from "express";
import { get } from "http";

const groupRouter = Router();

groupRouter.post('/', createGroupHandler);

groupRouter.post('/:groupId/members', addMemberToGroupHandler);

export default groupRouter;