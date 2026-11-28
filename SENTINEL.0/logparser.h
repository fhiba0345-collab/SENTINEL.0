#ifndef LOGPARSER_H
#define LOGPARSER_H

#include <string>
using namespace std;

struct LogEntry
{
    string timestamp;
    string username;
    string ip;
    string event;
};

class LogParser
{
public:
    bool parseLine(const string &line, LogEntry &entry);
};

#endif