#!/bin/zsh

.venv/bin/python terminal_mcp.py -vv --log-file terminal.log &
python_pid=$!

tunnel-client run --profile terminal-mac-mcp &
tunnel_pid=$!

cleanup() {
    trap - EXIT INT TERM

    echo "Stopping processes..."
    kill -TERM "$python_pid" "$tunnel_pid" 2>/dev/null
    wait "$python_pid" "$tunnel_pid" 2>/dev/null
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Keep the script running until tunnel-client exits
wait "$tunnel_pid"
