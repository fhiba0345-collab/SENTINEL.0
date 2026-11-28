#include "logparser.h"
#include <sstream>

using namespace std;

string trim(string text)
{
    size_t first = text.find_first_not_of(" \t\r\n");

    if (first == string::npos)
        return "";

    size_t last = text.find_last_not_of(" \t\r\n");

    return text.substr(first, last - first + 1);
}

bool LogParser::parseLine(const string &line, LogEntry &entry)
{
    string firstPart;

    stringstream ss(line);

    getline(ss, firstPart, '|');
    getline(ss, entry.ip, '|');
    getline(ss, entry.event);

    firstPart = trim(firstPart);
    entry.ip = trim(entry.ip);
    entry.event = trim(entry.event);

    stringstream firstStream(firstPart);

    firstStream >> entry.timestamp >> entry.username;

    if (entry.timestamp.empty() ||
        entry.username.empty() ||
        entry.ip.empty() ||
        entry.event.empty())
    {
        return false;
    }

    return true;
}