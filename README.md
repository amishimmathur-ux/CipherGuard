# CipherGuard - Password Security Tool

CipherGuard is a Java-based, menu-driven password security tool. It helps users check password strength, generate stronger passwords, review previous checks, and save an analysis report.

## Features

- **Password strength checker:** Evaluates password length, uppercase and lowercase letters, digits, symbols, and common-password usage.
- **Password suggestions:** Gives suggestions to improve weak passwords.
- **Password generator:** Creates random passwords using uppercase letters, lowercase letters, numbers, and symbols.
- **Secure password hashing:** Uses PBKDF2 with HMAC-SHA256 and a randomly generated salt.
- **Analysis history:** Keeps the results of password checks during the current program session.
- **Hash lookup:** Lets users view the hash associated with a previous analysis.
- **Report generation:** Saves analysis results to `password_report.txt`.
- **Security tips:** Displays basic password safety recommendations.

## Technologies Used

| Technology | Purpose |
|---|---|
| Java | Main programming language |
| Java OOP | Classes, inheritance, abstraction, and polymorphism |
| `SecureRandom` | Secure random values, salts, and generated passwords |
| PBKDF2 with HMAC-SHA256 | Password hashing |
| Java Collections | Stores analysis history |
| File handling | Writes the report to a text file |
| Multithreading | Runs report generation in a separate thread |

## Project Structure

The project is organized into separate classes:

| Class | Responsibility |
|---|---|
| `SecurityTool` | Abstract parent class for password tools |
| `PasswordChecker` | Checks password strength and provides suggestions |
| `PasswordGenerator` | Generates random passwords |
| `PasswordHasher` | Creates salted password hashes |
| `AnalysisResult` | Stores the result of a password analysis |
| `PasswordHistory` | Maintains and displays session history |
| `ReportWorker` | Saves the report using a separate thread |
| `Main` | Runs the menu and connects the features |

## Requirements

- Java Development Kit (JDK) installed
- Any Java IDE, or a terminal/command prompt

## How to Run

1. Clone the repository:

   ```bash
   git clone https://github.com/amishimmathur-ux/CipherGuard.git
   ```

2. Open the project in your Java IDE.

3. Make sure the Java source files are in the correct source folder.

4. Run `Main.java`.

If you are compiling from a terminal, move into the folder containing the `.java` files and run:

```bash
javac *.java
java Main
```

## Menu Options

When the program starts, it displays a menu to:

1. Check password strength
2. Generate a password
3. View password analysis history
4. Save the analysis report
5. View security tips
6. View the hash of a previous analysis
7. Exit

## Security Notes

- The original passwords are not saved in the analysis history or report.
- Each password hash uses a randomly generated salt.
- PBKDF2-HMAC-SHA256 is used to make password guessing more computationally expensive.
- The report contains password hashes, so keep `password_report.txt` private and do not commit it to a public repository.

## Concepts Practised

This project brings together several Java concepts:

- Object-oriented programming: abstraction, inheritance, encapsulation, and polymorphism
- Method overriding and constructor overloading
- Exception handling
- Collections using `ArrayList`
- File handling
- Multithreading
- Recursion
- Password hashing and secure random number generation

## Limitations

- Password history is stored only while the program is running.
- The common-password check uses a predefined list and is not an online breach check.
- The project uses rule-based password evaluation. It does not use machine learning or an AI model.

## Author

**Amishi Mathur**

GitHub: [amishimmathur-ux](https://github.com/amishimmathur-ux)

Project repository: [CipherGuard](https://github.com/amishimmathur-ux/CipherGuard)
