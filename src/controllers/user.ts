import { IPerson } from "@/models/user";
import { createPerson, getAllPeople, getPersonById } from "@/services/user";
import { Request, Response } from 'express';

export const getAllPeopleHandler = async (req: Request, res: Response) => {
  try {
    const people = await getAllPeople();
    res.status(200).json(people);
  } catch (error) {
    res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const getPersonByIdHandler = async (req: Request, res: Response) => {
  try {
    const { personId } = req.params;
    const person = await getPersonById(personId);
    if (!person) {
      return res.status(404).json({ message: 'Person not found.' });
    }
    res.status(200).json(person);
  } catch (error) {
     res.status(500).json({ message: 'An unknown error occurred.' });
  }
};

export const createPersonHandler = async (req: Request, res: Response) => {
  try {
    const personData: IPerson = req.body;
    const newPerson = await createPerson(personData);
    res.status(201).json(newPerson);
  } catch (error) {
    res.status(500).json({ message: 'An unknown error occurred.' });
  }
};