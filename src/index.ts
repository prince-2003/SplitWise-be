
import express, { Request, Response } from 'express';
import expenseRouter from '@routers/expense';

const app = express();
const PORT = process.env.PORT || 3000;



app.use(express.json());


app.use('/expenses', expenseRouter);

app.get('/', (req: Request, res: Response) => {
  res.send('Hello, TypeScript World!');
});

app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});