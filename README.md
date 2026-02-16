# Ransomware Detector Python
Author
Rupak Pandey
Cyber Security Student

Overview
This project is a Python based ransomware activity detector that monitors file system activity in real time and detects suspicious behavior. The tool identifies ransomware like activity such as rapid file modifications, suspicious file extensions, and known ransomware filename patterns. It provides a graphical user interface and stores detection logs for analysis and evidence.

Purpose
The purpose of this project is to demonstrate how ransomware behavior can be detected using file system monitoring, behavioral analysis, and threat indicators. This tool is designed for educational purposes and to simulate ransomware detection techniques used in real world cybersecurity systems.

Features
Real time file monitoring using watchdog library
Detection of known ransomware extensions such as lockbit, djvu, conti, wannacry, and others
Burst detection algorithm to identify mass file modifications in a short time period
Graphical user interface using Tkinter
Logging of detected events into CSV file
Logging of detected events into SQLite database
Safe ransomware simulation for testing and demonstration
Cross platform support for Windows and Linux
Process inspection using psutil library
Built in test mode for verifying detection algorithms

Technologies Used
Programming Language
Python

Libraries
Tkinter for graphical user interface
watchdog for file system monitoring
psutil for process inspection
sqlite3 for database storage
csv for file based logging

Algorithms Used
Burst Detection Algorithm
The tool monitors file system events and counts the number of changes within a specific time window. If the number of file modifications exceeds a predefined threshold, the system flags it as suspicious ransomware like behavior.

Extension and Filename Indicator Detection
The tool checks file extensions and filename patterns against a list of known ransomware indicators collected from real world threat intelligence sources.

Persistence Mechanism
All detected events are stored in two ways
CSV file for human readable logs
SQLite database for structured storage and future analysis

Installation Instructions

Step 1 Install Python
Make sure Python 3 is installed on your system.

Step 2 Install required libraries
Open terminal or command prompt and run

pip install watchdog psutil

Step 3 Download or clone the repository

git clone https://github.com/YAMI05-05/ransomware-detector-python.git

Step 4 Navigate to project folder

cd ransomware-detector-python

How to Run the Program

Run the application using

python ransomware_detector_compact.py

The graphical user interface will open. Select a folder and click Start Monitoring.

How to Run Tests

Run the built in tests using

python ransomware_detector_compact.py --test

This verifies that the detection algorithms are working correctly.

How the Detection Works

The tool monitors file activity in real time using the watchdog library. When files are created, modified, or renamed, the tool analyzes the file name and extension. If suspicious patterns or ransomware indicators are detected, the system logs the event and displays an alert in the interface.

The burst detection algorithm also detects when many files are modified quickly, which is a common ransomware behavior.

Log Storage

Logs are stored in the logs folder.

CSV log file contains readable event records
SQLite database contains structured event data

These logs provide evidence of detected suspicious activity.

Simulation Feature

The tool includes a safe simulation feature that creates and renames files to mimic ransomware behavior. This allows testing without using real malware.

Educational Value

This project demonstrates

File system monitoring
Cybersecurity threat detection concepts
Behavior based malware detection
GUI application development
Data persistence using file and database
Use of third party libraries

Limitations

This tool is designed for educational purposes and does not replace professional antivirus software. Advanced ransomware may use techniques that require kernel level detection.

Conclusion

This project successfully demonstrates how ransomware like behavior can be detected using Python. It combines real time monitoring, behavioral analysis, and threat intelligence indicators with a graphical interface and persistent logging system.

Repository Link

https://github.com/YAMI05-05/ransomware-detector-python