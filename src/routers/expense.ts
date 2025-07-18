import { addExpenseHandler, deleteExpenseHandler, getExpensesHandler, getGroupBalancesHandler, getGroupSettlementsHandler, updateExpenseHandler } from "@/controllers/expenses";
import { Router } from "express";

const expenseRouter = Router({ mergeParams: true });

expenseRouter.post('/expenses', addExpenseHandler);

expenseRouter.get('/expenses', getExpensesHandler);

expenseRouter.put('/expenses/:expenseId', updateExpenseHandler);

expenseRouter.delete('/expenses/:expenseId', deleteExpenseHandler);

expenseRouter.get('/balances', getGroupBalancesHandler);

expenseRouter.get('/settlements', getGroupSettlementsHandler);



export default expenseRouter;