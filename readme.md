# Split App Backend

This is the backend server for the Split App, a powerful tool designed to help groups of people split expenses fairly and calculate who owes money to whom. The system is built with a robust, group-based architecture and features real-time balance updates for a fast and reliable user experience.

This project is built with **Node.js**, **Express**, **TypeScript**, and **MongoDB** (with Mongoose).

## ✨ Features

- **Group Management:** Create dedicated groups for different purposes (e.g., "Goa Trip," "Roommate Rent") and add members.
- **Expense Tracking:** Add, update, and delete expenses within a specific group, ensuring costs are correctly allocated.
- **Real-Time Balance Calculation:** Balances are pre-calculated and updated instantly with every transaction. This means fetching who owes what is incredibly fast.
- **Simplified Settlements:** Automatically calculates the most efficient payment plan to settle all debts within a group, minimizing the number of transactions required.
- **Transactional Integrity:** Leverages MongoDB transactions to ensure that complex operations (like adding an expense and updating multiple balances) are atomic—either every step succeeds, or the entire operation is rolled back, preventing data inconsistency.

---

## 🏛️ Architectural Approach: Pre-Calculated Balances

To ensure a highly performant API, this backend uses a **pre-calculated balance** strategy instead of calculating totals on-demand.

When an expense is created, updated, or deleted, the system does not just modify the expense entry. It also instantly updates a dedicated `Balances` collection that tracks each person's financial state within each group. All of these database operations are wrapped in a **MongoDB transaction**. This guarantees that the user's balance is always accurate and in sync with the expense history.

This design makes reading balance and settlement data extremely fast, as it's a direct data lookup rather than a heavy computation.

---

## 🚀 Local Development Setup

Follow these steps to get the project running on your local machine.

### Prerequisites

- [Node.js](https://nodejs.org/en/) (v18 or later recommended)
- [npm](https://www.npmjs.com/) or [yarn](https://yarnpkg.com/)
- A running [MongoDB](https://www.mongodb.com/) instance (local or a free Atlas account)

### Installation & Setup

1.  **Clone the repository:**

    ```bash
    git clone https://github.com/prince-2003/SplitWise-be.git
    cd SplitWise-be
    ```

2.  **Install dependencies:**

    ```bash
    npm install
    ```

3.  **Create an environment file:**
    Create a `.env` file in the root of the project and add the necessary environment variables.

    ```
    # .env.example
    DATABASE_URI=your_mongodb_connection_string
    PORT=3000
    ```

4.  **Run the application:**

    - For development with live reloading:
      ```bash
      npm run dev
      ```
    - For a production build:
      ```bash
      npm run build
      npm run start
      ```

The server will start on the port you specified (e.g., `http://localhost:3000`).

---

## 📖 API Documentation

The server provides the following endpoints:

### Health Check

#### `GET /health`

Returns server status.

- **Success Response:** `"OK"`

### Groups

#### `POST /groups`

Creates a new group and adds its initial members.

- **Request Body:**
  ```json
  {
    "name": "Apartment Rent",
    "members": [
      { "name": "Shantanu", "email": "shantanu@example.com" },
      { "name": "Sanket", "email": "sanket@example.com" }
    ]
  }
  ```

#### `GET /groups/:patientID`

Gets a group by patient/person ID.

#### `POST /groups/:groupId/members`

Adds a new member to an existing group.

- **Request Body:**
  ```json
  {
    "name": "New Member",
    "email": "newmember@example.com"
  }
  ```

### Expenses

All expense routes are nested under a group: `/groups/:groupId/expenses`

#### `POST /groups/:groupId/expenses`

Adds a new expense to a specific group.

- **Request Body:**
  ```json
  {
    "description": "Monthly Rent",
    "amount": 30000,
    "paid_by": "person_id_of_sanket",
    "split_details": [
      { "id": "person_id_of_sanket", "share": 15000 },
      { "id": "person_id_of_shantanu", "share": 15000 }
    ]
  }
  ```

#### `GET /groups/:groupId/expenses`

Gets all expenses for a specific group.

- **Success Response:**
  ```json
  [
    {
      "_id": "expense_id",
      "description": "Monthly Rent",
      "amount": 30000,
      "paid_by": {
        "_id": "...",
        "name": "Sanket",
        "email": "sanket@example.com"
      },
      "split_details": [
        { "id": "person_id_of_sanket", "name": "Sanket", "share": 15000 },
        { "id": "person_id_of_shantanu", "name": "Shantanu", "share": 15000 }
      ]
    }
  ]
  ```

#### `PUT /groups/:groupId/expenses/:expenseId`

Updates an existing expense.

#### `DELETE /groups/:groupId/expenses/:expenseId`

Deletes an expense.

#### `GET /groups/:groupId/balances`

Gets the current balance for every member in the group.

- **Success Response:**
  ```json
  [
    {
      "person": {
        "_id": "...",
        "name": "Sanket",
        "email": "sanket@example.com"
      },
      "balance": 15000
    },
    {
      "person": {
        "_id": "...",
        "name": "Shantanu",
        "email": "shantanu@example.com"
      },
      "balance": -15000
    }
  ]
  ```

#### `GET /groups/:groupId/settlements`

Calculates the simplified payment plan to settle all debts in the group.

- **Success Response:**
  ```json
  [
    {
      "from": { "name": "Shantanu", "email": "shantanu@example.com" },
      "to": { "name": "Sanket", "email": "sanket@example.com" },
      "amount": 15000
    }
  ]
  ```

### Users

#### `GET /users`

Gets all people/users in the system.

#### `POST /users`

Creates a new person/user.

- **Request Body:**
  ```json
  {
    "name": "John Doe",
    "email": "john@example.com"
  }
  ```

#### `GET /users/:personId`

Gets a specific person's details, including all groups and balances they are associated with.

- **Success Response:**
  ```json
  {
    "_id": "...",
    "name": "Shantanu",
    "email": "shantanu@example.com",
    "balances": [
      {
        "group": { "_id": "...", "name": "Apartment Rent" },
        "amount": -15000
      }
    ]
  }
  ```

---

## 🗄️ Database Schema

The application uses four main models:

- **`Person`**: Stores user information (`name`, `email`).
- **`Group`**: Stores group details (`name`) and a list of `members`.
- **`Expense`**: Stores transaction details (`description`, `amount`, `paid_by`, `group`, `split_details`).
- **`Balance`**: Stores the pre-calculated balance (`amount`) for a `person` within a `group`.

---

## 💡 Known Limitations & Assumptions

- **Assumption:** Within the context of this application, user emails are treated as unique identifiers.
- **Limitation:** The system does not currently handle multi-currency transactions. All expenses are assumed to be in a single, Indian currency.
