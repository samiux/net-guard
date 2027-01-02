# Open a long-lived connection that keeps the process alive
python3 -c "
import socket, time
s = socket.socket()
s.settimeout(30)
s.connect(('210.51.100.1', 4444))
time.sleep(30)
" &
PY_PID=$!
echo "python PID = $PY_PID, waiting for responder..."
sleep 8
echo ""
# Check if it got killed
if ps -p $PY_PID >/dev/null 2>&1; then
    echo "❌ still alive — kill did not work"
else
    echo "✅ process killed successfully"
fi
