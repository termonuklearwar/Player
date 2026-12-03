package com.brouken.player;

import android.util.Log;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

public class AudioSyncSender {
    private static final String TAG = "AudioSyncSender";

    private final String host;
    private final int port;
    private DatagramSocket socket;
    private InetAddress addr;
    private volatile boolean running;
    private volatile boolean suppressQueuedMessages;
    private String currentFile = "";
    private long currentPos = 0;
    private String currentState = "IDLE";
    private int currentAudioTrack = 0;

    // Очередь сообщений для отправки в фоне
    private final BlockingQueue<byte[]> queue = new ArrayBlockingQueue<>(50);
    private Thread senderThread;
    private final Object sendLock = new Object();

    public AudioSyncSender(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public void start() {
        try {
            socket = new DatagramSocket();
            addr = InetAddress.getByName(host);
            running = true;
            senderThread = new Thread(this::senderLoop, "AudioSyncSender");
            senderThread.setDaemon(true);
            senderThread.start();
            Log.e(TAG, "=== started -> " + host + ":" + port
                    + " resolvedAddr=" + addr.getHostAddress()
                    + " socket=" + socket.isBound());
        } catch (Exception e) {
            Log.e(TAG, "=== start FAILED", e);
        }
    }

    public void setFile(String file) {
        this.currentFile = file != null ? file : "";
        Log.e(TAG, "=== setFile: " + currentFile);
    }

    public void update(long positionMs, boolean playing, int audioTrack) {
        this.currentPos = positionMs;
        this.currentState = playing ? "PLAY" : "PAUSE";
        this.currentAudioTrack = Math.max(0, audioTrack);
        suppressQueuedMessages = false;
    }

    public void clear() {
        this.currentFile = "";
        this.currentState = "IDLE";
    }

    public void send() {
    if (!running || suppressQueuedMessages || socket == null || addr == null) return;

    try {
        String json = "{\"file\":\"" + escape(currentFile) + "\","
                + "\"pos\":" + currentPos + ","
                + "\"state\":\"" + currentState + "\","
                + "\"atrack\":" + currentAudioTrack + "}";
        byte[] data = json.getBytes(StandardCharsets.UTF_8);
        if (!queue.offer(data)) {
            queue.poll();
            queue.offer(data);
        }
    } catch (Exception e) {
        Log.e(TAG, "=== enqueue FAILED", e);
    }
}

    /** Фоновый поток, который реально отправляет UDP-пакеты. */
    private void senderLoop() {
        Log.e(TAG, "=== senderLoop started");
        while (running) {
            try {
                byte[] data = queue.poll(500, TimeUnit.MILLISECONDS);
                if (data == null) continue;
                if (socket == null || addr == null) break;

                synchronized (sendLock) {
                    if (!running || socket == null || socket.isClosed()) break;
                    if (suppressQueuedMessages) continue;
                    DatagramPacket packet = new DatagramPacket(data, data.length, addr, port);
                    socket.send(packet);
                }
                Log.e(TAG, "=== sent " + data.length + " bytes");
            } catch (InterruptedException ie) {
                break;
            } catch (Exception e) {
                Log.e(TAG, "=== send EXCEPTION", e);
            }
        }
        Log.e(TAG, "=== senderLoop ended");
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /** Sends IDLE immediately while keeping the periodic sync sender alive. */
    public void sendIdleNow() {
        suppressQueuedMessages = true;
        currentFile = "";
        currentPos = 0;
        currentState = "IDLE";
        queue.clear();
        synchronized (sendLock) {
            try {
                if (running && socket != null && !socket.isClosed() && addr != null) {
                        String q = String.valueOf((char) 34);
                        String json = "{" + q + "file" + q + ":" + q + q + "," + q + "pos" + q + ":0," + q + "state" + q + ":" + q + "IDLE" + q + "}";
                    byte[] data = json.getBytes(StandardCharsets.UTF_8);
                    socket.send(new DatagramPacket(data, data.length, addr, port));
                    Log.e(TAG, "=== IDLE sent");
                }
            } catch (Exception e) {
                Log.e(TAG, "=== IDLE send FAILED", e);
            }
        }
    }

    /**
     * Sends the terminal IDLE state synchronously before closing the socket.
     * This avoids dropping the final command when the background queue is stopped.
     */
    public void sendIdleAndStop() {
        // Stop periodic updates immediately, but never perform UDP I/O on the UI thread.
        running = false;
        suppressQueuedMessages = true;
        queue.clear();

        final DatagramSocket socketToClose = socket;
        final InetAddress addressToUse = addr;
        Thread finalSender = new Thread(() -> {
            synchronized (sendLock) {
                try {
                    if (socketToClose != null && !socketToClose.isClosed() && addressToUse != null) {
                        String q = String.valueOf((char) 34);
                        String json = "{" + q + "file" + q + ":" + q + q + "," + q + "pos" + q + ":0," + q + "state" + q + ":" + q + "IDLE" + q + "}";
                        byte[] data = json.getBytes(StandardCharsets.UTF_8);
                        socketToClose.send(new DatagramPacket(data, data.length, addressToUse, port));
                        Log.i(TAG, "=== final IDLE sent asynchronously");
                    } else {
                        Log.w(TAG, "=== final IDLE skipped: socket unavailable");
                    }
                } catch (Exception e) {
                    Log.e(TAG, "=== final IDLE send FAILED asynchronously", e);
                } finally {
                    closeSocket();
                }
            }
            if (senderThread != null) senderThread.interrupt();
            senderThread = null;
            Log.i(TAG, "=== stopped after final IDLE attempt");
        }, "AudioSyncFinalIdle");
        finalSender.setDaemon(true);
        finalSender.start();
        Log.i(TAG, "=== final IDLE queued on background thread");
    }

    public void stop() {
        running = false;
        queue.clear();
        synchronized (sendLock) {
            closeSocket();
        }
        if (senderThread != null) senderThread.interrupt();
        senderThread = null;
        Log.e(TAG, "=== stopped");
    }

    private void closeSocket() {
        if (socket != null) {
            try {
                socket.close();
            } catch (Exception ignored) {}
        }
        socket = null;
        addr = null;
    }
}