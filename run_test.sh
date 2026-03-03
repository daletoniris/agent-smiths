#!/bin/bash
python3 smiths.py &
AGENT_PID=$!
sleep 3
python3 mission_client.py "$@"
kill $AGENT_PID