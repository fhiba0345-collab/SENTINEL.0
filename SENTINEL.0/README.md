### "SENTINEL" – A Security Log Analyzer.

SENTINEL is a C++ cybersecurity project designed to analyze system log files and will identify suspicious login activity.
it is inspired to act like a security guard per se by reporting any type of activity that feels suspicious so one avoids any future compromise.

## Main Features:

- Reads security log entries from text files.
- It extracts timestamps, usernames, IP addresses, and event types.
- Detects and reports repeated failed login attempts.
- Identifies successful logins following repeated failures.
- Detects multiple usernames associated with a single IP address.
- Generates security reports automatically.
- Handles invalid log entries and unknown event types.

## Technologies Used

-- **C++:** 
Main programming language used to develop SENTINEL.
**File Handling:**
 Used to read input log files and generate security reports.
**String Parsing:**
 Used to extract relevant information from log entries.
**Maps:**
 Used to track failed login attempts and suspicious activity by IP address.
**Sets:**
 Used to identify unique usernames associated with each IP address.
**Object-Oriented Programming (OOP):** 
Used to organise log-parsing functionality into a separate class.

## Project Structure

- `main.cpp` – Main program and security analysis logic.
- `LogParser.cpp` – Implements log parsing functionality.
- `LogParser.h` – Contains log parser declarations.
- `data/` – Stores sample input log files.
- `reports/` – Stores generated security reports.
- `README.md` – Project documentation.

## How to Run

# Compile the project using:
g++ -std=c++17 main.cpp LogParser.cpp -o Sentinel

# Run the program by using:
./Sentinel

## Project Purpose

SENTINEL is developed to explore fundamental cybersecurity concepts through C++ programming, with a focus on log analysis, suspicious login detection, and basic security monitoring.
it will read logs analyze them,identify suspicious patterns and then generate a respective security report.

