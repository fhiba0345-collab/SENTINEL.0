#include "logparser.h"
#include <iostream>
#include <fstream>
#include <string>
#include <sstream>
#include <map>
#include <set>

using namespace std;

int main()
{
    string filename = "sampledata.txt";
    string line;

    ifstream logFile("data/sampledata.txt");

    if (!logFile.is_open())
    {
        cout << "Error: Unable to open log file." << endl;
        return 1;
    }

    map<string, int> failedAttempts;
    map<string, int> suspiciousSuccess;
    map<string, set<string>> usernamesByIP;

    cout << "=== SENTINEL SECURITY ===" << endl;
    cout << "\nAnalyzing Security Logs...\n\n";
    bool logFound = false;
    LogParser parser;
    while (getline(logFile, line))
    {
        logFound = true;
        LogEntry entry;

        if (!parser.parseLine(line, entry))
        {
            cout << "Invalid log entry skipped: " << line << endl;
            continue;
        }

        string timestamp = entry.timestamp;
        string username = entry.username;
        string ip = entry.ip;
        string event = entry.event;

        if (timestamp.empty() || username.empty() || ip.empty() || event.empty())
        {
            cout << "Invalid log entry skipped: " << line << endl;
            continue;
        }
        if (event != "LOGIN_SUCCESS" && event != "LOGIN_FAILED")
        {
            cout << "Unknown event type skipped: " << event << endl;
            continue;
        }
        usernamesByIP[ip].insert(username);

        cout << "Time: " << timestamp << endl;
        cout << "User: " << username << endl;
        cout << "IP: " << ip << endl;
        cout << "Event: " << event << endl;

        if (event == "LOGIN_FAILED")
        {
            failedAttempts[ip]++;
        }

        else if (event == "LOGIN_SUCCESS" && failedAttempts[ip] >= 3)
        {
            suspiciousSuccess[ip]++;
        }

        cout << "--------------------------" << endl;
    }
    if (!logFound)
    {
        cout << "Warning: Log file is empty!" << endl;
    }
    logFile.close();

    cout << "\n=== SECURITY ALERTS ===" << endl;

    cout << "\n=== SECURITY ALERTS ===" << endl;

    ofstream report("reports/security_report.txt");

    if (!report.is_open())
    {
        cout << "Error: Unable to create report!" << endl;
        return 1;
    }

    report << "=== SENTINEL SECURITY REPORT ===\n\n";

    for (const auto &entry : failedAttempts)
    {
        if (entry.second >= 3)
        {
            cout << "WARNING: Repeated failed logins detected!" << endl;
            cout << "IP Address: " << entry.first << endl;
            cout << "Failed Attempts: " << entry.second << endl;

            report << "WARNING: Repeated failed logins detected!\n";
            report << "IP Address: " << entry.first << "\n";
            report << "Failed Attempts: " << entry.second << "\n\n";
        }
    }
    for (const auto &entry : suspiciousSuccess)
    {
        if (entry.second > 0)
        {
            cout << "\nALERT: Successful login after repeated failures!" << endl;
            cout << "IP Address: " << entry.first << endl;

            report << "ALERT: Successful login after repeated failures!\n";
            report << "IP Address: " << entry.first << "\n\n";
        }
    }
    for (const auto &entry : usernamesByIP)
    {
        if (entry.second.size() >= 3)
        {
            cout << "\nALERT: Multiple usernames detected from one IP!" << endl;
            cout << "IP Address: " << entry.first << endl;

            report << "ALERT: Multiple usernames detected from one IP!\n";
            report << "IP Address: " << entry.first << "\n";
            report << "Number of usernames: " << entry.second.size() << "\n\n";
        }
    }
    report.close();

    cout << "\nSecurity report saved successfully!" << endl;
    cout << "\nLog analysis completed!" << endl;

    return 0;
}
