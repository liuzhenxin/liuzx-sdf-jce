package org.liuzx.jce.provider.session;

import com.sun.jna.Pointer;
import org.liuzx.jce.jna.SDFLibrary;
import org.liuzx.jce.provider.SDFConfig;
import org.liuzx.jce.provider.exception.SDFErrorConstants;
import org.liuzx.jce.provider.log.LiuzxProviderLogger;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

public class SDFSessionManager {

	private static final LiuzxProviderLogger logger = LiuzxProviderLogger.getLogger(SDFSessionManager.class);

	public static final String POOL_SIZE_PROPERTY = "liuzx.sdf.session.pool-size";

	public static final String BORROW_TIMEOUT_PROPERTY = "liuzx.sdf.session.borrow-timeout-ms";

	private static final int DEFAULT_POOL_SIZE = 16;

	private static final long DEFAULT_TIMEOUT_MS = 5000;

	private static volatile Integer lastOpenSessionReturnCode;

	private final BlockingQueue<SDFSession> sessionPool;

	private final Set<SDFSession> allSessions; // Tracks all sessions for shutdown cleanup

	private final SDFLibrary sdfLibrary;

	private final int poolSize;

	private final long borrowTimeoutMillis;

	private volatile boolean initialized;

	private volatile boolean shutdown;

	private boolean recoveringDevice;

	private final Object deviceLock = new Object();

	/**
	 * 全局唯一设备句柄，所有会话共享。数盾要求一个应用只打开一次设备并全局复用；
	 * 会话（SDF_OpenSession）可以有多个。
	 */
	private volatile Pointer deviceHandle;

	// Double-checked locking: SDFLibrary is loaded first, then pool is initialized.
	// This avoids the JNI_OnLoad circular callback issue during Native.load().
	private static volatile SDFSessionManager INSTANCE;

	public static SDFSessionManager getInstance() {
		if (INSTANCE == null) {
			synchronized (SDFSessionManager.class) {
				if (INSTANCE == null) {
					// Step 1: Ensure native library is loaded (may trigger JNI callbacks)
					SDFLibrary lib = SDFLibrary.getInstance();
					// Step 2: Now safe to create SessionManager (JNI callbacks won't
					// recurse)
					INSTANCE = new SDFSessionManager(lib);
				}
			}
		}
		return INSTANCE;
	}

	/** Returns the raw return code from the most recent {@code SDF_OpenSession} call. */
	public static Integer getLastOpenSessionReturnCode() {
		return lastOpenSessionReturnCode;
	}

	private SDFSessionManager(SDFLibrary sdfLibrary) {
		this.sdfLibrary = sdfLibrary;
		this.poolSize = positiveIntProperty(POOL_SIZE_PROPERTY, DEFAULT_POOL_SIZE);
		this.borrowTimeoutMillis = positiveLongProperty(BORROW_TIMEOUT_PROPERTY, DEFAULT_TIMEOUT_MS);
		this.sessionPool = new ArrayBlockingQueue<>(poolSize);
		this.allSessions = Collections.synchronizedSet(new LinkedHashSet<SDFSession>());
	}

	private synchronized void ensureInitialized() {
		if (shutdown) {
			throw new IllegalStateException("SDF session manager has been shut down");
		}
		if (initialized)
			return;
		try {
			initializePool();
			if (sessionPool.isEmpty()) {
				throw new IllegalStateException("SDF session pool initialization created zero sessions");
			}
			Runtime.getRuntime().addShutdownHook(new Thread(this::shutdown, "SDFSessionManager-Shutdown"));
			initialized = true;
		}
		catch (Exception e) {
			logger.error("SDF session pool init failed, will retry on next request", e);
			throw e instanceof RuntimeException
					? (RuntimeException) e
					: new IllegalStateException("SDF session pool initialization failed", e);
		}
	}

	private void initializePool() {
		logger.info("Initializing SDF session pool with size {}...", poolSize);
		for (int i = 0; i < poolSize; i++) {
			SDFSession session = openSession();
			if (session == null) {
				logger.error("Failed to initialize SDF session pool (stopped at {} sessions).", sessionPool.size());
				break;
			}
			sessionPool.add(session);
			allSessions.add(session);
			logger.debug("Created and added session #{} to the pool.", i + 1);
		}
		logger.info("SDF session pool initialized with {} sessions.", sessionPool.size());
	}

	/**
	 * 打开一个新的 SDF 会话。设备句柄全局唯一（数盾要求一个应用只打开一次设备并复用），
	 * 所有会话共享同一个 device handle；会话打开失败且错误码表明连接/设备失效时，
	 * 关闭并重建全局设备句柄后重试一次。
	 * @return 新会话，失败返回 null
	 */
	private SDFSession openSession() {
		try {
			for (int attempt = 0; attempt < 2; attempt++) {
				Pointer device = openDeviceIfNeeded();
				if (device == null) {
					return null;
				}
				Pointer[] phSessionHandle = new Pointer[1];
				int rv = sdfLibrary.SDF_OpenSession(device, phSessionHandle);
				lastOpenSessionReturnCode = rv;
				if (rv == 0) {
					if (phSessionHandle[0] == null || Pointer.nativeValue(phSessionHandle[0]) == 0L) {
						logger.error("SDF_OpenSession returned success but produced a null session handle");
						return null;
					}
					return new SDFSession(device, phSessionHandle[0], this);
				}
				logger.warn("SDF_OpenSession failed: raw return code={} (0x{})", rv,
						String.format("%08X", rv));
				if (!isSessionLost(rv)) {
					return null;
				}
				startDeviceRecovery();
				if (!finishDeviceRecovery()) {
					return null;
				}
			}
			return null;
		}
		catch (Exception e) {
			logger.error("Failed to open SDF session", e);
			return null;
		}
	}

	/**
	 * 惰性打开全局设备句柄（标准 SDF_OpenDevice，必要时回退厂商路径扩展）。
	 * @return 设备句柄；失败返回 null
	 */
	private Pointer openDeviceIfNeeded() {
		Pointer existing = deviceHandle;
		if (existing != null) {
			return existing;
		}
		synchronized (deviceLock) {
			if (deviceHandle != null) {
				return deviceHandle;
			}
			Pointer[] phDeviceHandle = new Pointer[1];
			String configPath = SDFConfig.getInstance().getConfigPath();
			int rv = SDFDeviceOpener.open(sdfLibrary, phDeviceHandle, configPath);
			if (rv != 0) {
				logger.warn("SDF device open failed (configPath={}): {}",
						configPath == null ? "<none>" : configPath, rv);
				return null;
			}
			if (phDeviceHandle[0] == null || Pointer.nativeValue(phDeviceHandle[0]) == 0L) {
				if (!allowSiqtNullDeviceHandle()) {
					logger.error("SDF_OpenDevice returned success but produced a null device handle");
					return null;
				}
				// SIQT 测试库不写设备句柄。JNA 传入原生 NULL，Java 侧仍能区分已打开和未初始化。
				phDeviceHandle[0] = Pointer.createConstant(0L);
			}
			deviceHandle = phDeviceHandle[0];
			return deviceHandle;
		}
	}

	private static boolean allowSiqtNullDeviceHandle() {
		return Boolean.getBoolean("liuzx.sdf.test.allow-null-device-handle")
				&& !Boolean.getBoolean(SDFConfig.LIBRARY_FALLBACK_ENABLED_PROPERTY)
				&& "libSIQT_sdf.so".equals(new File(System.getProperty(SDFConfig.LIBRARY_PATH_PROPERTY, "")).getName());
	}

	/** 关闭并清空全局设备句柄（设备失效重建或 shutdown 时使用）。 */
	private void resetDevice() {
		synchronized (deviceLock) {
			Pointer device = deviceHandle;
			deviceHandle = null;
			if (device != null) {
				try {
					int rv = sdfLibrary.SDF_CloseDevice(device);
					if (rv != 0) {
						logger.warn("SDF_CloseDevice failed: {}", rv);
					}
				}
				catch (RuntimeException | LinkageError closeError) {
					logger.warn("Failed to close SDF device", closeError);
				}
			}
		}
	}

	/**
	 * 判断 SDF 返回码是否表明会话/连接已失效（需要销毁并重建会话）。
	 */
	public static boolean isSessionLost(int rv) {
		return rv == SDFErrorConstants.SDR_UNKNOWERR || rv == SDFErrorConstants.SDR_COMMFAIL
				|| rv == SDFErrorConstants.SDR_HARDFAIL || rv == SDFErrorConstants.SDR_OPENDEVICE
				|| rv == SDFErrorConstants.SDR_OPENSESSION
				// HSM 未就绪（数盾 0x01000403）：会话不可用，销毁重建以在 HSM 恢复后自愈
				|| rv == SDFErrorConstants.SDR_HSM_NOT_READY;
	}

	private void startDeviceRecovery() {
		if (recoveringDevice) {
			return;
		}
		recoveringDevice = true;
		logger.warn("Discarding idle SDF sessions before reconnecting the device.");
		SDFSession idle;
		while ((idle = sessionPool.poll()) != null) {
			discardSession(idle);
		}
	}

	private boolean finishDeviceRecovery() {
		if (recoveringDevice) {
			// 借出的会话可能仍在调用 SDK，归还后才能关闭共享设备句柄。
			if (!allSessions.isEmpty()) {
				return false;
			}
			resetDevice();
			recoveringDevice = false;
		}
		return true;
	}

	private void discardSession(SDFSession session) {
		allSessions.remove(session);
		try {
			session.destroy();
		}
		catch (RuntimeException | LinkageError ex) {
			logger.warn("Failed to close discarded SDF session", ex);
		}
	}

	public synchronized SDFSession borrowSession() {
		ensureInitialized();
		logger.debug("Attempting to borrow a session from the pool...");
		long started = System.nanoTime();
		while (true) {
			if (shutdown) {
				throw new IllegalStateException("SDF session manager has been shut down");
			}
			if (sessionPool.isEmpty()) {
				replenishSession();
			}
			SDFSession session = sessionPool.poll();
			if (session != null) {
				if (session.isDestroyed() || session.isBroken()) {
					discardSession(session);
					continue;
				}
				logger.debug("Session borrowed successfully. Pool size now: {}", sessionPool.size());
				return session;
			}
			long remaining = TimeUnit.MILLISECONDS.toNanos(borrowTimeoutMillis) - (System.nanoTime() - started);
			if (remaining <= 0) {
				throw new IllegalStateException(
						"Could not get SDF session from pool within " + borrowTimeoutMillis + "ms");
			}
			try {
				TimeUnit.NANOSECONDS.timedWait(this, remaining);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new RuntimeException("Interrupted while waiting for SDF session", e);
			}
		}
	}

	synchronized void returnSession(SDFSession session) {
		if (!allSessions.contains(session) || sessionPool.contains(session)) {
			return;
		}
		if (session.requiresDeviceRecovery()) {
			startDeviceRecovery();
		}
		if (recoveringDevice || session.isDestroyed() || session.isBroken()) {
			if (session.isBroken()) {
				logger.warn("Discarding a broken SDF session (HSM connection lost), opening a replacement.");
			}
			discardSession(session);
			replenishSession();
		}
		else {
			sessionPool.add(session);
			logger.debug("Session returned to the pool. Pool size now: {}", sessionPool.size());
		}
		notifyAll();
	}

	/**
	 * 池未满时补开一个会话，保持池容量（在失效会话被销毁后调用）。
	 */
	private synchronized void replenishSession() {
		if (shutdown || allSessions.size() >= poolSize || !finishDeviceRecovery()) {
			return;
		}
		if (allSessions.isEmpty()) {
			initializePool();
			if (!sessionPool.isEmpty()) {
				notifyAll();
			}
			return;
		}
		SDFSession session = openSession();
		if (session != null) {
			sessionPool.offer(session);
			allSessions.add(session);
			logger.info("Replenished SDF session pool ({} / {}).", sessionPool.size(), poolSize);
			notifyAll();
		}
	}

	public int getPoolSize() {
		return poolSize;
	}

	public int getAvailableSessionCount() {
		return sessionPool.size();
	}

	public long getBorrowTimeoutMillis() {
		return borrowTimeoutMillis;
	}

	public SDFLibrary getSdfLibrary() {
		return sdfLibrary;
	}

	public synchronized void shutdown() {
		if (shutdown) {
			return;
		}
		shutdown = true;
		initialized = false;
		logger.info("Shutting down SDF session pool ({} in pool + {} checked out)...", sessionPool.size(),
				allSessions.size() - sessionPool.size());
		synchronized (allSessions) {
			for (SDFSession session : allSessions) {
				session.destroy();
			}
			allSessions.clear();
		}
		sessionPool.clear();
		resetDevice();
		notifyAll();
		logger.info("SDF session pool shut down complete.");
	}

	/**
	 * Convert a password char[] to byte[] without creating an intermediate String. This
	 * avoids the password being interned as a String in the JVM string pool. Callers
	 * should clear the returned array after use.
	 */
	public static byte[] passwordToBytes(char[] password) {
		if (password == null || password.length == 0) {
			return new byte[0];
		}
		ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
		byte[] bytes = new byte[byteBuffer.remaining()];
		byteBuffer.get(bytes);
		return bytes;
	}

	/**
	 * Acquire access right for an internal key index, zeroing the transient password byte
	 * array in a finally block so PIN material does not linger in the heap. Returns the
	 * SDF return code (0 = success).
	 */
	public int getPrivateKeyAccessRight(SDFSession session, int keyIndex, char[] password) {
		if (password == null || password.length == 0) {
			return 0;
		}
		byte[] pwdBytes = passwordToBytes(password);
		try {
			return sdfLibrary.SDF_GetPrivateKeyAccessRight(session.getSessionHandle(), keyIndex, pwdBytes,
					pwdBytes.length);
		}
		finally {
			Arrays.fill(pwdBytes, (byte) 0);
		}
	}

	private static int positiveIntProperty(String name, int defaultValue) {
		String value = System.getProperty(name);
		if (value == null || value.trim().isEmpty()) {
			return defaultValue;
		}
		try {
			int parsed = Integer.parseInt(value.trim());
			if (parsed <= 0) {
				throw new IllegalArgumentException(name + " must be greater than zero");
			}
			return parsed;
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException(name + " must be a positive integer", ex);
		}
	}

	private static long positiveLongProperty(String name, long defaultValue) {
		String value = System.getProperty(name);
		if (value == null || value.trim().isEmpty()) {
			return defaultValue;
		}
		try {
			long parsed = Long.parseLong(value.trim());
			if (parsed <= 0) {
				throw new IllegalArgumentException(name + " must be greater than zero");
			}
			return parsed;
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException(name + " must be a positive integer", ex);
		}
	}

}
