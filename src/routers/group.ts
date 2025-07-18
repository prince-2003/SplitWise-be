import { addMemberToGroupHandler, createGroupHandler, getGroupByPatientIdHandler } from "@/controllers/group";
import { Router } from "express";
import { get } from "http";

const groupRouter = Router();

groupRouter.post('/', createGroupHandler);

groupRouter.get('/:patientID', getGroupByPatientIdHandler);

groupRouter.post('/:groupId/members', addMemberToGroupHandler);

export default groupRouter;