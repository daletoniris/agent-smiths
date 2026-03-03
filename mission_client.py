import pymcp
import sys
import time
import json
import os

import argparse

def main():
    parser = argparse.ArgumentParser(description="Send a mission to the agent.")
    parser.add_argument("mission_type", help="The type of mission to send.")
    parser.add_argument("mission_args", nargs='*', help="The arguments for the mission.")
    args = parser.parse_args()

    client = pymcp.MCPClient("localhost", 5000)
    client.connect()

    # Clean up any stale result file before starting
    result_file = client.queue_file + ".result"
    if os.path.exists(result_file):
        print("Removing stale result file.")
        os.remove(result_file)

    mission_details = {}
    if args.mission_type == 'analyze_web_vulnerability':
        mission_details['url'] = args.mission_args[0] if args.mission_args else ''
    elif args.mission_type == 'analyze_phishing':
        mission_details['email_path'] = args.mission_args[0] if args.mission_args else ''
    elif args.mission_type == 'analyze_ssl_vulnerability':
        mission_details['target'] = args.mission_args[0] if args.mission_args else ''
        if len(args.mission_args) > 1:
            mission_details['ports'] = args.mission_args[1].split(',')
        else:
            mission_details['ports'] = []


    mission = {
        'mission_type': args.mission_type,
        'mission_details': mission_details
    }
    
    client.send(mission)
    print("Mission sent. Waiting for result...")

    # Assuming the client object stores the last used queue file path
    result_file = client.queue_file + ".result"
    while not os.path.exists(result_file):
        time.sleep(1)

    with open(result_file, "r") as f:
        result = json.load(f)
    
    os.remove(result_file)

    print(f"Result received: {json.dumps(result, indent=2)}")

    client.disconnect()

if __name__ == "__main__":
    main()