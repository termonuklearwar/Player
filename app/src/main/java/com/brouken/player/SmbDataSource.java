package com.brouken.player;

import android.net.Uri;
import android.util.Log;

import androidx.annotation.Nullable;
import androidx.media3.common.C;
import androidx.media3.common.util.UnstableApi;
import androidx.media3.datasource.BaseDataSource;
import androidx.media3.datasource.DataSource;
import androidx.media3.datasource.DataSpec;

import com.hierynomus.msdtyp.AccessMask;
import com.hierynomus.msfscc.FileAttributes;
import com.hierynomus.mssmb2.SMB2CreateDisposition;
import com.hierynomus.mssmb2.SMB2CreateOptions;
import com.hierynomus.mssmb2.SMB2ShareAccess;
import com.hierynomus.smbj.SMBClient;
import com.hierynomus.smbj.auth.AuthenticationContext;
import com.hierynomus.smbj.connection.Connection;
import com.hierynomus.smbj.session.Session;
import com.hierynomus.smbj.share.DiskShare;
import com.hierynomus.smbj.share.File;

import java.io.IOException;
import java.util.EnumSet;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

@UnstableApi
public class SmbDataSource extends BaseDataSource {

    private static final String TAG = "SmbDataSource";
    // Two ordered SMB streams overlap network waits while keeping the prefetch order deterministic.
    private static final int NUM_READERS = 2;
    private static final int READ_BLOCK_SIZE = 1024 * 1024;
    private static final int PREFETCH_QUEUE_SIZE = 10;
    private static final int SMB_TIMEOUT_SECONDS = 15;
    private static final int SMB_FUTURE_TIMEOUT_SECONDS = 20;

    public static class SmbConfig {
        public final String host, share, path, user, password, domain;
        public SmbConfig(String host, String share, String path,
                         String user, String password, String domain) {
            this.host = host; this.share = share; this.path = path;
            this.user = user; this.password = password; this.domain = domain;
        }
    }

    private static class Reader {
        SMBClient client;
        Connection conn;
        Session session;
        DiskShare share;
        File file;
        int id;
    }

    private Reader[] readers = new Reader[NUM_READERS];
    private SmbConfig config;
    private ExecutorService executor;

    private Uri uri;
    private long fileSize;
    private long position;
    private long bytesRemaining;
    private volatile boolean opened;
    private volatile boolean schedulerFinished = true;
    private volatile IOException readError;
    private boolean transferStartedCalled;

    private volatile BlockingQueue<byte[]> queue;
    private Thread schedulerThread;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean closeStarted = new AtomicBoolean(false);

    private byte[] currentBlock;
    private int currentBlockPos;
    private volatile long lastQueueWaitLogNanos;

    public SmbDataSource() { super(true); }

    public static SmbConfig parseUri(Uri uri, String user, String password, String domain) {
        if (uri == null || uri.getHost() == null || uri.getPathSegments().isEmpty()) {
            throw new IllegalArgumentException("Invalid smb:// URI");
        }
        String host = uri.getHost();
        String share = uri.getPathSegments().get(0);
        StringBuilder pathBuilder = new StringBuilder();
        for (int i = 1; i < uri.getPathSegments().size(); i++) {
            if (pathBuilder.length() > 0) pathBuilder.append('\\');
            pathBuilder.append(uri.getPathSegments().get(i));
        }
        return new SmbConfig(host, share, pathBuilder.toString(), user, password, domain);
    }

    @Override
    public long open(DataSpec dataSpec) throws IOException {
        Log.e(TAG, "!!! open() pos=" + dataSpec.position);
        this.uri = dataSpec.uri;
        this.position = dataSpec.position;
        this.config = parseUri(uri, SmbCredentials.user, SmbCredentials.password, SmbCredentials.domain);

        transferInitializing(dataSpec);

        closeStarted.set(false);
        opened = true;
        schedulerFinished = false;
        readError = null;
        transferStartedCalled = false;
        readers = new Reader[NUM_READERS];

        try {
            for (int i = 0; i < NUM_READERS; i++) {
                openReader(i, config);
            }
            Log.e(TAG, "!!! all readers ready");

            fileSize = readers[0].file.getFileInformation().getStandardInformation().getEndOfFile();
            bytesRemaining = Math.max(0, fileSize - position);

            queue = new ArrayBlockingQueue<>(PREFETCH_QUEUE_SIZE);
            executor = Executors.newFixedThreadPool(NUM_READERS);

            transferStarted(dataSpec);
            transferStartedCalled = true;
            startScheduler(position);

            Log.e(TAG, "!!! open SUCCESS fileSize=" + fileSize);
            return bytesRemaining;

        } catch (Exception e) {
            Log.e(TAG, "!!! open EXCEPTION", e);
            try {
                close();
            } catch (IOException closeError) {
                e.addSuppressed(closeError);
            }
            throw new IOException("SMB open failed: " + e.getMessage(), e);
        }
    }

    private Reader openReader(int id, SmbConfig c) throws IOException {
        Reader r = new Reader();
        r.id = id;
        readers[id] = r;
        com.hierynomus.smbj.SmbConfig sc = com.hierynomus.smbj.SmbConfig.builder()
                .withTimeout(SMB_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                .withSoTimeout(SMB_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                .withReadTimeout(SMB_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                .withWriteTimeout(SMB_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                .withMultiProtocolNegotiate(true)
                .build();
        r.client = new SMBClient(sc);
        r.conn = r.client.connect(c.host);
        AuthenticationContext auth = new AuthenticationContext(
                c.user,
                c.password != null ? c.password.toCharArray() : new char[0],
                c.domain != null ? c.domain : ""
        );
        r.session = r.conn.authenticate(auth);
        r.share = (DiskShare) r.session.connectShare(c.share);

        EnumSet<AccessMask> accessMask = EnumSet.of(AccessMask.GENERIC_READ);
        EnumSet<SMB2ShareAccess> shareAccess = EnumSet.of(SMB2ShareAccess.FILE_SHARE_READ);
        EnumSet<SMB2CreateOptions> opts = EnumSet.noneOf(SMB2CreateOptions.class);

        r.file = r.share.openFile(
                c.path, accessMask,
                EnumSet.of(FileAttributes.FILE_ATTRIBUTE_NORMAL),
                shareAccess, SMB2CreateDisposition.FILE_OPEN, opts);
        return r;
    }

    private void startScheduler(long startPos) {
        running.set(true);
        schedulerFinished = false;
        schedulerThread = new Thread(() -> schedulerLoop(startPos), "SmbScheduler");
        schedulerThread.setDaemon(true);
        schedulerThread.start();
    }

    private void schedulerLoop(long startPos) {
        final BlockingQueue<byte[]> outputQueue = queue;
        final ExecutorService workerExecutor = executor;
        final Reader[] activeReaders = readers;
        if (outputQueue == null || workerExecutor == null) return;
        long pos = startPos;
        Future<byte[]>[] pendingFutures = null;
        Log.e(TAG, "!!! scheduler start at " + pos + " readers=" + NUM_READERS);

        try {
            while (running.get() && pos < fileSize) {
                int count = (int) Math.min(NUM_READERS,
                        (fileSize - pos + READ_BLOCK_SIZE - 1) / READ_BLOCK_SIZE);
                if (count <= 0) break;

                Future<byte[]>[] futures = new Future[count];
                pendingFutures = futures;
                long batchStart = System.nanoTime();
                int totalBytes = 0;

                for (int i = 0; i < count; i++) {
                    if (!running.get()) return;
                    // Reader 1 supplies the first block; observed long reads have repeatedly come from reader 0.
                    // Enqueue the earliest block before waiting for reader 0's following block.
                    final Reader r = activeReaders[(i + 1) % NUM_READERS];
                    final long readPos = pos + (long) i * READ_BLOCK_SIZE;
                    final int len = (int) Math.min(READ_BLOCK_SIZE, fileSize - readPos);
                    futures[i] = workerExecutor.submit(() -> readFromReader(r, readPos, len));
                }

                for (int i = 0; i < count; i++) {
                    if (!running.get()) return;

                    final byte[] data;
                    try {
                        data = futures[i].get(SMB_FUTURE_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        cancelFutures(futures);
                        Thread.currentThread().interrupt();
                        if (running.get()) {
                            readError = new IOException("SMB prefetch interrupted", e);
                        }
                        return;
                    } catch (ExecutionException e) {
                        cancelFutures(futures);
                        readError = new IOException("SMB block read failed", e.getCause());
                        Log.e(TAG, "!!! future " + i + " failed", e.getCause());
                        running.set(false);
                        return;
                    } catch (TimeoutException e) {
                        cancelFutures(futures);
                        readError = new IOException("SMB block read timed out after " +
                                SMB_FUTURE_TIMEOUT_SECONDS + " seconds", e);
                        Log.e(TAG, "!!! future " + i + " timed out", e);
                        running.set(false);
                        return;
                    }

                    if (data == null || data.length == 0) {
                        cancelFutures(futures);
                        readError = new IOException("SMB returned an empty block at " +
                                (pos + (long) i * READ_BLOCK_SIZE));
                        running.set(false);
                        return;
                    }

                    final int expectedLength = (int) Math.min(READ_BLOCK_SIZE,
                            fileSize - (pos + (long) i * READ_BLOCK_SIZE));
                    if (data.length != expectedLength) {
                        cancelFutures(futures);
                        readError = new IOException("Short SMB block at " +
                                (pos + (long) i * READ_BLOCK_SIZE) + ": expected " +
                                expectedLength + ", received " + data.length);
                        running.set(false);
                        return;
                    }

                    while (running.get()) {
                        if (outputQueue.offer(data, 200, TimeUnit.MILLISECONDS)) break;
                    }
                    if (!running.get()) {
                        cancelFutures(futures);
                        return;
                    }
                    totalBytes += data.length;
                }

                long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - batchStart);
                long speed = (totalBytes / 1024) / Math.max(elapsed, 1);
                Log.e(TAG, "!!! batch " + count + " = " + totalBytes + "B in " + elapsed
                        + "ms speed=" + speed + "MB/s queue=" + queue.size());

                pos += totalBytes;
                pendingFutures = null;
            }
        } catch (InterruptedException e) {
            cancelFutures(pendingFutures);
            Thread.currentThread().interrupt();
            if (running.get()) {
                readError = new IOException("SMB scheduler interrupted", e);
            }
        } catch (Exception e) {
            cancelFutures(pendingFutures);
            if (running.get()) {
                readError = e instanceof IOException ? (IOException) e :
                        new IOException("SMB scheduler failed", e);
                Log.e(TAG, "!!! scheduler failed", e);
            }
            running.set(false);
        } finally {
            cancelFutures(pendingFutures);
            running.set(false);
            schedulerFinished = true;
            Log.e(TAG, "!!! scheduler finished at " + pos +
                    (readError != null ? " with error" : ""));
        }
    }

    private byte[] readFromReader(Reader r, long filePos, int length) throws IOException {
        byte[] buffer = new byte[length];
        int totalGot = 0;
        while (totalGot < length) {
            int chunk = (int) Math.min(1024 * 1024, length - totalGot);
            long readStarted = System.nanoTime();
            final int got;
            try {
                got = r.file.read(buffer, filePos + totalGot, totalGot, chunk);
            } catch (Exception e) {
                long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - readStarted);
                Log.e(TAG, "!!! SMB read failed reader=" + r.id
                        + " offset=" + (filePos + totalGot)
                        + " requested=" + chunk + " completed=" + totalGot
                        + " elapsed=" + elapsedMs + "ms", e);
                if (e instanceof IOException) throw (IOException) e;
                throw new IOException("SMB read failed at " + (filePos + totalGot), e);
            }
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - readStarted);
            if (elapsedMs >= 1000) {
                Log.w(TAG, "!!! slow SMB read reader=" + r.id
                        + " offset=" + (filePos + totalGot)
                        + " requested=" + chunk + " received=" + got
                        + " elapsed=" + elapsedMs + "ms");
            }
            if (got <= 0) {
                throw new IOException("Unexpected end of SMB file at " +
                        (filePos + totalGot) + " of " + fileSize);
            }
            totalGot += got;
        }
        return buffer;
    }

    private static void cancelFutures(Future<byte[]>[] futures) {
        if (futures == null) return;
        for (Future<byte[]> future : futures) {
            if (future != null && !future.isDone()) {
                future.cancel(true);
            }
        }
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        if (length == 0) return 0;
        if (!opened) throw new IOException("SMB source is not open");

        if (currentBlock == null || currentBlockPos >= currentBlock.length) {
            currentBlock = null;
            currentBlockPos = 0;

            while (currentBlock == null) {
                BlockingQueue<byte[]> inputQueue = queue;
                if (inputQueue != null) {
                    try {
                        currentBlock = inputQueue.poll(1, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException("Interrupted while waiting for SMB data", e);
                    }
                }

                if (currentBlock != null) break;
                if (readError != null) {
                    throw new IOException("SMB read failed", readError);
                }
                if (schedulerFinished) {
                    return C.RESULT_END_OF_INPUT;
                }
                if (!opened) {
                    throw new IOException("SMB source was closed while reading");
                }
                long nowNanos = System.nanoTime();
                if (nowNanos - lastQueueWaitLogNanos >= TimeUnit.SECONDS.toNanos(5)) {
                    Log.w(TAG, "!!! SMB queue empty; schedulerFinished=" + schedulerFinished
                            + " running=" + running.get()
                            + " readError=" + (readError != null));
                    lastQueueWaitLogNanos = nowNanos;
                }
            }

            if (currentBlock.length == 0) {
                throw new IOException("SMB reader produced an empty block");
            }
            currentBlockPos = 0;
            bytesRemaining -= currentBlock.length;
        }

        int available = currentBlock.length - currentBlockPos;
        int toCopy = Math.min(available, length);
        System.arraycopy(currentBlock, currentBlockPos, buffer, offset, toCopy);
        currentBlockPos += toCopy;
        bytesTransferred(toCopy);
        return toCopy;
    }

    @Nullable
    @Override
    public Uri getUri() { return uri; }

    @Override
    public void close() throws IOException {
        if (!closeStarted.compareAndSet(false, true)) return;

        Log.e(TAG, "!!! close requested opened=" + opened
                + " queue=" + (queue != null ? queue.size() : -1)
                + " thread=" + Thread.currentThread().getName());

        opened = false;
        running.set(false);
        schedulerFinished = true;

        final Thread closingScheduler = schedulerThread;
        schedulerThread = null;
        if (closingScheduler != null) closingScheduler.interrupt();

        final ExecutorService closingExecutor = executor;
        executor = null;
        if (closingExecutor != null) closingExecutor.shutdownNow();

        final BlockingQueue<byte[]> closingQueue = queue;
        queue = null;
        if (closingQueue != null) closingQueue.clear();

        final Reader[] closingReaders = readers;
        readers = new Reader[NUM_READERS];

        currentBlock = null;
        currentBlockPos = 0;

        if (transferStartedCalled) {
            transferStartedCalled = false;
            transferEnded();
        }

        Runnable cleanup = () -> {
            if (closingScheduler != null && closingScheduler != Thread.currentThread()) {
                boolean interrupted = false;
                while (closingScheduler.isAlive()) {
                    try {
                        closingScheduler.join();
                    } catch (InterruptedException e) {
                        interrupted = true;
                    }
                }
                if (interrupted) Thread.currentThread().interrupt();
            }

            if (closingExecutor != null) {
                boolean interrupted = false;
                while (!closingExecutor.isTerminated()) {
                    try {
                        closingExecutor.awaitTermination(1, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        interrupted = true;
                    }
                }
                if (interrupted) Thread.currentThread().interrupt();
            }

            closeReaderResources(closingReaders);
            Log.e(TAG, "!!! close cleanup complete");
        };

        Thread cleanupThread = new Thread(cleanup, "SmbCleanup");
        cleanupThread.setDaemon(true);
        cleanupThread.start();
        Log.e(TAG, "!!! SMB cleanup scheduled in background");
    }

    private void closeReaderResources(Reader[] resources) {
        if (resources == null) return;
        for (Reader r : resources) {
            if (r == null) continue;
            try { if (r.file != null) r.file.close(); } catch (Exception e) {
                Log.w(TAG, "Error closing SMB file", e);
            }
            try { if (r.share != null) r.share.close(); } catch (Exception e) {
                Log.w(TAG, "Error closing SMB share", e);
            }
            try { if (r.session != null) r.session.close(); } catch (Exception e) {
                Log.w(TAG, "Error closing SMB session", e);
            }
            try { if (r.conn != null) r.conn.close(); } catch (Exception e) {
                Log.w(TAG, "Error closing SMB connection", e);
            }
            try { if (r.client != null) r.client.close(); } catch (Exception e) {
                Log.w(TAG, "Error closing SMB client", e);
            }
        }
    }

    public static class Factory implements DataSource.Factory {
        @Override
        public DataSource createDataSource() { return new SmbDataSource(); }
    }

    public static class SmbCredentials {
        public static String user = "guest";
        public static String password = "";
        public static String domain = "WORKGROUP";
    }
}