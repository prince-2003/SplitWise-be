import { addExpenseHandler, getExpensesHandler, getGroupBalancesHandler, getGroupSettlementsHandler } from "@/controllers/expenses";
import { Router } from "express";

const expenseRouter = Router({ mergeParams: true });

expenseRouter.post('/expenses', addExpenseHandler);

expenseRouter.get('/expenses', getExpensesHandler);

expenseRouter.get('/balances', getGroupBalancesHandler);

expenseRouter.get('/settlements', getGroupSettlementsHandler);



export default expenseRouter;