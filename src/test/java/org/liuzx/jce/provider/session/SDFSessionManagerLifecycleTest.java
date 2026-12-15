package org.liuzx.jce.provider.session;

import com.sun.jna.Pointer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.liuzx.jce.jna.SDFLibrary;
import org.liuzx.jce.jna.structure.DEVICEINFO;
import org.liuzx.jce.provider.SDFConfig;
import org.liuzx.jce.provider.mac.SDFMacSpi;
import org.liuzx.jce.provider.exception.SDFErrorConstants;
import org.liuzx.jce.provider.exception.SDFException;
import org.liuzx.jce.provider.util.DeviceInfoUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SDFSessionManagerLifecycleTest {

    @AfterEach
    public void clearProperties() {
        System.clearProperty(SDFSessionManager.POOL_SIZE_PROPERTY);
        System.clearProperty(SDFSessionManager.BORROW_TIMEOUT_PROPERTY);
        System.clearProperty(SDFConfig.VENDOR_CONFIG_PATH_PROPERTY);
        System.clearProperty(SDFConfig.CONFIG_PATH_PROPERTY);
    }

    @Test
    public void zeroSessionInitializationIsNotMarkedSuccessful() throws Exception {
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "1");
        SDFLibrary failingLibrary = libraryProxy(null, null, 1);
        SDFSessionManager manager = newManager(failingLibrary);

        Method ensureInitialized = SDFSessionManager.class.getDeclaredMethod("ensureInitialized");
        ensureInitialized.setAccessible(true);
        InvocationTargetException error = assertThrows(InvocationTargetException.class,
                () -> ensureInitialized.invoke(manager));

        Field initialized = SDFSessionManager.class.getDeclaredField("initialized");
        initialized.setAccessible(true);
        assertTrue(error.getCause() instanceof IllegalStateException);
        assertTrue(error.getCause().getMessage().contains("zero sessions"));
        assertFalse(initialized.getBoolean(manager));
        assertEquals(0, manager.getAvailableSessionCount());

        manager.shutdown();
    }

    @Test
    public void nullDeviceHandleRequiresBothSiqtLibraryAndTestOptIn() throws Exception {
        String optIn = "liuzx.sdf.test.allow-null-device-handle";
        String previousFlag = System.clearProperty(optIn);
        String previousLibrary = System.getProperty(SDFConfig.LIBRARY_PATH_PROPERTY);
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "1");
        RestartingDevice device = new RestartingDevice();
        device.omitDeviceHandle = true;
        SDFSessionManager manager = newManager(device.library());
        try {
            System.setProperty(SDFConfig.LIBRARY_PATH_PROPERTY, "/etc/siqt/libSIQT_sdf.so");
            assertThrows(IllegalStateException.class, manager::borrowSession);
            System.setProperty(optIn, "true");
            System.setProperty(SDFConfig.LIBRARY_PATH_PROPERTY, "/usr/lib64/libsdhsmcrypto.so");
            assertThrows(IllegalStateException.class, manager::borrowSession);
            assertEquals(0, device.sessionSequence.get());

            System.setProperty(SDFConfig.LIBRARY_PATH_PROPERTY, "/etc/siqt/libSIQT_sdf.so");
            device.omitSessionHandle = true;
            assertThrows(IllegalStateException.class, manager::borrowSession);
            device.omitSessionHandle = false;
            try (SDFSession session = manager.borrowSession()) {
                assertEquals(0L, Pointer.nativeValue(session.getDeviceHandle()));
                assertEquals(1L, Pointer.nativeValue(session.getSessionHandle()));
            }
        }
        finally {
            manager.shutdown();
            restoreProperty(optIn, previousFlag);
            restoreProperty(SDFConfig.LIBRARY_PATH_PROPERTY, previousLibrary);
        }
        assertEquals(1, device.closedSessions.get());
        assertEquals(1, device.closedDevices.get());
    }

    private static void restoreProperty(String name, String value) {
        if (value == null) {
            System.clearProperty(name);
        }
        else {
            System.setProperty(name, value);
        }
    }

    @Test
    public void successfulOpenWithoutSessionHandleLeavesPoolEmpty() throws Exception {
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "1");
        RestartingDevice device = new RestartingDevice();
        device.omitSessionHandle = true;
        SDFSessionManager manager = newManager(device.library());
        try {
            assertThrows(IllegalStateException.class, manager::borrowSession);
            assertEquals(0, manager.getAvailableSessionCount());

            device.omitSessionHandle = false;
            try (SDFSession session = manager.borrowSession()) {
                assertFalse(session.isDestroyed());
            }
            assertEquals(1, manager.getAvailableSessionCount());
        }
        finally {
            manager.shutdown();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    public void shutdownIsPublicTerminalAndIdempotent() throws Exception {
        AtomicInteger closedSessions = new AtomicInteger();
        AtomicInteger closedDevices = new AtomicInteger();
        SDFLibrary library = libraryProxy(closedSessions, closedDevices, 0);
        SDFSessionManager manager = newManager(library);
        SDFSession session = new SDFSession(new Pointer(1), new Pointer(2), manager);

        Field allSessionsField = SDFSessionManager.class.getDeclaredField("allSessions");
        allSessionsField.setAccessible(true);
        ((Set<SDFSession>) allSessionsField.get(manager)).add(session);
        Field sessionPoolField = SDFSessionManager.class.getDeclaredField("sessionPool");
        sessionPoolField.setAccessible(true);
        ((BlockingQueue<SDFSession>) sessionPoolField.get(manager)).add(session);

        // The device handle is shared and owned by the manager; seed it to assert shutdown closes it once.
        Field deviceHandleField = SDFSessionManager.class.getDeclaredField("deviceHandle");
        deviceHandleField.setAccessible(true);
        deviceHandleField.set(manager, new Pointer(9));

        manager.shutdown();
        manager.shutdown();

        assertEquals(1, closedSessions.get());
        assertEquals(1, closedDevices.get());
        assertEquals(0, manager.getAvailableSessionCount());
        assertThrows(IllegalStateException.class, manager::borrowSession);
    }

    @Test
    public void configuredVendorFileFallsBackToExtendedOpenDeviceWhenStandardFails() throws Exception {
        SDFDeviceOpener.resetCapabilities();
        Path config = Files.createTempFile("sdf-vendor-", ".ini");
        System.setProperty(SDFConfig.VENDOR_CONFIG_PATH_PROPERTY, config.toString());
        AtomicReference<String> receivedConfigPath = new AtomicReference<String>();
        AtomicInteger standardOpenCalls = new AtomicInteger();
        SDFLibrary library = (SDFLibrary) Proxy.newProxyInstance(
                SDFLibrary.class.getClassLoader(),
                new Class<?>[]{SDFLibrary.class},
                (proxy, method, args) -> {
                    if ("SDF_OpenDevice".equals(method.getName())) {
                        // Standard-first: tried once, rejected so the path-aware extension runs.
                        standardOpenCalls.incrementAndGet();
                        return 0x01000112;
                    }
                    if ("SDF_OpenDeviceWithPath".equals(method.getName())) {
                        throw new UnsatisfiedLinkError("Error looking up function 'SDF_OpenDeviceWithPath'");
                    }
                    if ("SDF_OpenDeviceEx".equals(method.getName())) {
                        ((Pointer[]) args[0])[0] = new Pointer(10);
                        receivedConfigPath.set((String) args[1]);
                        return 0;
                    }
                    if ("SDF_OpenSession".equals(method.getName())) {
                        ((Pointer[]) args[1])[0] = new Pointer(11);
                        return 0;
                    }
                    return method.getReturnType() == Integer.TYPE ? 0 : null;
                });
        SDFSessionManager manager = newManager(library);

        Method openSession = SDFSessionManager.class.getDeclaredMethod("openSession");
        openSession.setAccessible(true);
        SDFSession session = (SDFSession) openSession.invoke(manager);

        assertEquals(1, standardOpenCalls.get());
        assertEquals(config.toRealPath().toString(), receivedConfigPath.get());
        session.destroy();
        manager.shutdown();
        Files.deleteIfExists(config);
    }

    @Test
    public void shudunDeviceProbeRecoversAfterRestartInTheSameProcess() throws Exception {
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "3");
        String previousVendor = System.setProperty(SDFConfig.VENDOR_PROPERTY, "Shudun");
        RestartingDevice device = new RestartingDevice();
        SDFSessionManager manager = newManager(device.library());
        Field singleton = SDFSessionManager.class.getDeclaredField("INSTANCE");
        singleton.setAccessible(true);
        Object previousManager = singleton.get(null);
        singleton.set(null, manager);
        try {
            DeviceInfoUtil.getDeviceInfo();
            try (SDFSession inFlight = manager.borrowSession()) {
                device.online.set(false);
                device.generation.incrementAndGet();

                assertThrows(SDFException.class, DeviceInfoUtil::getDeviceInfo);
                assertEquals(2, device.closedSessions.get(), "丢弃探测会话及池中的旧会话");
                assertEquals(0, device.closedDevices.get(), "等待借出的会话归还");
                assertEquals(0, manager.getAvailableSessionCount());
                assertFalse(inFlight.isDestroyed());
            }
            assertEquals(3, device.closedSessions.get());
            assertEquals(1, device.closedDevices.get());
            assertEquals(0, manager.getAvailableSessionCount(), "设备离线时保持空池");

            device.online.set(true);
            DeviceInfoUtil.getDeviceInfo();
            assertEquals(3, manager.getAvailableSessionCount());
            assertEquals(2, device.successfulDeviceOpens.get());
            assertEquals(1, device.invalidProbes.get(), "旧句柄没有再次用于探测");
        }
        finally {
            singleton.set(null, previousManager);
            manager.shutdown();
            if (previousVendor == null) {
                System.clearProperty(SDFConfig.VENDOR_PROPERTY);
            }
            else {
                System.setProperty(SDFConfig.VENDOR_PROPERTY, previousVendor);
            }
        }
    }

    @Test
    public void macCleanupCommunicationFailureDiscardsSessionAndPreservesPrimaryError() throws Exception {
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "1");
        RestartingDevice device = new RestartingDevice();
        SDFSessionManager manager = newManager(device.library());
        Field singleton = SDFSessionManager.class.getDeclaredField("INSTANCE");
        singleton.setAccessible(true);
        Object previous = singleton.get(null);
        singleton.set(null, manager);
        try {
            Mac mac = new Mac(new SDFMacSpi.SM4(), null, "SM4MAC") { };
            mac.init(new SecretKeySpec(new byte[16], "SM4"));
            device.destroyKeyResult = SDFErrorConstants.SDR_COMMFAIL;
            SDFException cleanup = assertThrows(SDFException.class, () -> mac.doFinal(new byte[16]));
            assertEquals("SDF_DestroyKey", cleanup.getFunctionName());
            assertEquals(SDFErrorConstants.SDR_COMMFAIL, cleanup.getErrorCode());
            assertEquals(1, device.closedSessions.get());
            assertEquals(1, manager.getAvailableSessionCount());

            device.macResult = SDFErrorConstants.SDR_MACERR;
            SDFException primary = assertThrows(SDFException.class, () -> mac.doFinal(new byte[16]));
            assertEquals("SDF_CalculateMAC", primary.getFunctionName());
            assertEquals(2, device.closedSessions.get());

            device.destroyKeyResult = 0;
            device.macResult = 0;
            assertEquals(16, mac.doFinal(new byte[16]).length);
            assertEquals(2, device.closedSessions.get());
        }
        finally {
            singleton.set(null, previous);
            manager.shutdown();
        }
    }

    @Test
    public void ordinaryInputErrorKeepsTheSession() throws Exception {
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "1");
        RestartingDevice device = new RestartingDevice();
        SDFSessionManager manager = newManager(device.library());
        try {
            Pointer handle;
            try (SDFSession session = manager.borrowSession()) {
                handle = session.getSessionHandle();
                session.checkResult(SDFErrorConstants.SDR_INARGERR);
            }
            try (SDFSession session = manager.borrowSession()) {
                assertEquals(handle, session.getSessionHandle());
                assertEquals(0, session.readDeviceInfo(new DEVICEINFO.ByReference()));
            }
            assertEquals(0, device.closedSessions.get());
            assertEquals(0, device.closedDevices.get());
        }
        finally {
            manager.shutdown();
        }
    }

    private static final class RestartingDevice {
        private final AtomicBoolean online = new AtomicBoolean(true);
        private final AtomicInteger generation = new AtomicInteger(1);
        private final AtomicInteger sessionSequence = new AtomicInteger();
        private final AtomicInteger successfulDeviceOpens = new AtomicInteger();
        private final AtomicInteger closedDevices = new AtomicInteger();
        private final AtomicInteger closedSessions = new AtomicInteger();
        private final AtomicInteger invalidProbes = new AtomicInteger();
        private boolean omitDeviceHandle;
        private boolean omitSessionHandle;
        private int macResult;
        private int destroyKeyResult;

        private SDFLibrary library() {
            return (SDFLibrary) Proxy.newProxyInstance(SDFLibrary.class.getClassLoader(),
                    new Class<?>[]{SDFLibrary.class}, (proxy, method, args) -> {
                        switch (method.getName()) {
                            case "SDF_OpenDevice":
                                if (!online.get()) {
                                    return SDFErrorConstants.SDR_COMMFAIL;
                                }
                                if (!omitDeviceHandle) {
                                    ((Pointer[]) args[0])[0] = new Pointer(generation.get());
                                }
                                successfulDeviceOpens.incrementAndGet();
                                return 0;
                            case "SDF_OpenSession":
                                long device = Pointer.nativeValue((Pointer) args[0]);
                                if (!omitSessionHandle) {
                                    ((Pointer[]) args[1])[0] = new Pointer(device * 100 + sessionSequence.incrementAndGet());
                                }
                                return 0;
                            case "SDF_ImportKey":
                                ((Pointer[]) args[3])[0] = new Pointer(25);
                                return 0;
                            case "SDF_CalculateMAC":
                                return macResult;
                            case "SDF_DestroyKey":
                                return destroyKeyResult;
                            case "SDF_GetDeviceInfo":
                                long session = Pointer.nativeValue((Pointer) args[0]);
                                if (session / 100 != generation.get()) {
                                    invalidProbes.incrementAndGet();
                                    return SDFErrorConstants.SDR_INARGERR;
                                }
                                return 0;
                            case "SDF_CloseSession":
                                closedSessions.incrementAndGet();
                                return 0;
                            case "SDF_CloseDevice":
                                closedDevices.incrementAndGet();
                                return 0;
                            default:
                                throw new AssertionError(method.getName());
                        }
                    });
        }
    }

    private static SDFSessionManager newManager(SDFLibrary library) throws Exception {
        Constructor<SDFSessionManager> constructor =
                SDFSessionManager.class.getDeclaredConstructor(SDFLibrary.class);
        constructor.setAccessible(true);
        return constructor.newInstance(library);
    }

    private static SDFLibrary libraryProxy(AtomicInteger closedSessions, AtomicInteger closedDevices,
            int openDeviceResult) {
        return (SDFLibrary) Proxy.newProxyInstance(
                SDFLibrary.class.getClassLoader(),
                new Class<?>[]{SDFLibrary.class},
                (proxy, method, args) -> {
                    if ("SDF_OpenDevice".equals(method.getName())) {
                        return openDeviceResult;
                    }
                    if ("SDF_CloseSession".equals(method.getName()) && closedSessions != null) {
                        closedSessions.incrementAndGet();
                    }
                    if ("SDF_CloseDevice".equals(method.getName()) && closedDevices != null) {
                        closedDevices.incrementAndGet();
                    }
                    return method.getReturnType() == Integer.TYPE ? 0 : null;
                });
    }
}
