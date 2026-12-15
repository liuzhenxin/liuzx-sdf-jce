import com.sun.jna.Pointer;
import org.liuzx.jce.jna.SDFLibrary;
import org.liuzx.jce.provider.exception.SDFErrorConstants;
import org.liuzx.jce.provider.exception.SDFException;
import org.liuzx.jce.provider.session.SDFSession;
import org.liuzx.jce.provider.session.SDFSessionManager;

import java.lang.reflect.Constructor;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Offline check. No vendor library or device required. */
public final class SiqtConnectionTest {
    private static final int COMM = SDFErrorConstants.SDR_COMMFAIL;

    public static void main(String[] args) throws Exception {
        verify(0, 0, 0, null);
        verify(COMM, 0, 0, "SDF_ImportKey");
        verify(0, 0, COMM, "SDF_DestroyKey");
        verify(0, SDFErrorConstants.SDR_MACERR, COMM, "SDF_CalculateMAC");
        System.out.println("4 offline cases passed");
    }

    private static void verify(int imp, int mac, int destroy, String expected) throws Exception {
        List<String> events = new ArrayList<>();
        Pointer session = new Pointer(1);
        Pointer key = new Pointer(2);
        SDFLibrary stub = (SDFLibrary) Proxy.newProxyInstance(SDFLibrary.class.getClassLoader(),
                new Class<?>[]{SDFLibrary.class}, (proxy, method, args) -> {
                    String name = method.getName();
                    if (name.startsWith("SDF_")) {
                        events.add(name.substring(4));
                    }
                    switch (name) {
                        case "SDF_OpenDevice":
                            ((Pointer[]) args[0])[0] = new Pointer(3);
                            return 0;
                        case "SDF_OpenSession":
                            ((Pointer[]) args[1])[0] = session;
                            return 0;
                        case "SDF_GetDeviceInfo":
                        case "SDF_CloseSession":
                        case "SDF_CloseDevice":
                            return 0;
                        case "SDF_GenerateRandom":
                            if (args[0] != session || (int) args[1] != 16) throw new AssertionError(name);
                            return 0;
                        case "SDF_ImportKey":
                            if (args[0] != session) throw new AssertionError(name);
                            if (imp == 0) ((Pointer[]) args[3])[0] = key;
                            return imp;
                        case "SDF_CalculateMAC":
                        case "SDF_DestroyKey":
                            if (args[0] != session || args[1] != key) throw new AssertionError(name);
                            return name.equals("SDF_DestroyKey") ? destroy : mac;
                        default:
                            throw new AssertionError(name);
                    }
                });
        Constructor<SDFSessionManager> ctor = SDFSessionManager.class.getDeclaredConstructor(SDFLibrary.class);
        ctor.setAccessible(true);
        System.setProperty(SDFSessionManager.POOL_SIZE_PROPERTY, "1");
        SDFSessionManager manager = ctor.newInstance(stub);
        try (SDFSession borrowed = manager.borrowSession()) {
            try {
                SiqtConnection.calculateOnce(stub, borrowed);
                if (expected != null) throw new AssertionError(expected);
            } catch (SDFException failure) {
                if (!failure.getFunctionName().equals(expected)) throw failure;
                if (mac != 0 && destroy != 0 && (failure.getSuppressed().length != 1
                        || !((SDFException) failure.getSuppressed()[0]).getFunctionName().equals("SDF_DestroyKey"))) {
                    throw new AssertionError("Lost cleanup failure");
                }
            }
        } finally {
            manager.shutdown();
        }
        List<String> order = new ArrayList<>(Arrays.asList("OpenDevice", "OpenSession", "GenerateRandom", "ImportKey"));
        if (imp == 0) order.addAll(Arrays.asList("CalculateMAC", "DestroyKey"));
        if (imp == COMM || destroy == COMM) order.addAll(Arrays.asList("CloseSession", "OpenSession"));
        order.addAll(Arrays.asList("CloseSession", "CloseDevice"));
        if (!events.equals(order)) throw new AssertionError(events);
    }
}
