#! usr/bin/env python3

import subprocess
import json
import requests

# ----------------------------------------------------------------------
# 1. Define the Tools available to the LLM using JSON Schema
# ----------------------------------------------------------------------
tools_definition = [
    {
        'type': 'function',
        'function': {
            'name': 'run_shell_command',
            'description': 'Executes allowed local system commands to fetch system details.',
            'parameters': {
                'type': 'object',
                'properties': {
                    'command': {
                        'type': 'string',
                        'enum': ['df -h', 'free -m', 'uptime'],
                        'description': 'The specific safe shell command to execute.'
                    }
                },
                'required': ['command']
            }
        }
    }
]


# ----------------------------------------------------------------------
# 2. Define the Actual Python/Shell code execution engine
# ----------------------------------------------------------------------
def execute_local_tool(name, arguments):
    """
    Executes the tool requested by the LLM and returns the string output.
    """
    if name == 'run_shell_command':
        cmd = arguments.get('command')
        print(f'[SYSTEM] LLM triggered tool execution: `{cmd}`')

        # Run the command securely using subprocess
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                return result.stdout
            return f'Error: {result.stderr}'
        except Exception as e:
            return f'Execution failed: {str(e)}'

    return 'Error: Tool not found.'


# ----------------------------------------------------------------------
# 3. The Orchestration Loop
# ----------------------------------------------------------------------
def run_conversation():
    url = 'http://127.0.0.1:8080/v1/chat/completions'

    # Initialize chat history
    messages = [
        {'role': 'user', 
         'content': 'How much free disk space do I have left on this server right now?'}]

    print(f'Prompt: {messages[0]['content']}\nThinking...')

    # FIRST PASS: Give the model the prompt and the tool schemas
    payload = {
        'messages': messages,
        'tools': tools_definition,
        # Keep temp low for deterministic tool routing
        'temperature': 0.1}

    response = requests.post(url, json=payload).json()
    message = response['choices'][0]['message']

    # Check if the LLM signaled it wants to call a tool
    if 'tool_calls' in message and message['tool_calls']:
        tool_call = message['tool_calls'][0]
        tool_name = tool_call['function']['name']
        tool_args = json.loads(tool_call['function']['arguments'])
        tool_id = tool_call['id']

        # Execute the shell command locally
        tool_output = execute_local_tool(tool_name, tool_args)

        # Update the context memory:
        # A) Add the LLM's original request to use a tool
        messages.append(message)
        # B) Add the tool's actual response output back into the array
        messages.append({
            'role': 'tool',
            'tool_call_id': tool_id,
            'name': tool_name,
            'content': tool_output})

        # SECOND PASS: Return everything to the model so it can formulate an answer
        print('Feeding tool results back to LLM...')
        final_payload = {
            'messages': messages,
            'temperature': 0.7}
        
        final_response = requests.post(url, json=final_payload).json()
        print('\n--- Final LLM Response ---')
        print(final_response['choices'][0]['message']['content'])
    else:
        print('\n--- LLM Response (No tool used) ---')
        print(message['content'])


if __name__ == '__main__':
    run_conversation()
