package org.liuzx.jce.provider;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * BUILD-02 静态门禁：依赖 JAR 签名不得硬编码版本化文件名。
 *
 * <p>升级 JNA/Gson 后文件名会变化，若签名配置仍写死旧文件名，依赖 jar 将保持未签名，
 * 运行期 JCE 会抛 {@code JCE cannot authenticate the provider LiuZX}。</p>
 */
class DependencySigningConfigTest {

    private static String pomText() throws Exception {
        Path pom = Paths.get("pom.xml");
        assertTrue(Files.isRegularFile(pom), "pom.xml not found from working dir "
                + Paths.get("").toAbsolutePath());
        return new String(Files.readAllBytes(pom), StandardCharsets.UTF_8);
    }

    @Test
    void pomDoesNotHardcodeVersionedDependencyJarNames() throws Exception {
        String pom = pomText();
        assertFalse(pom.contains("jna-5.10.0.jar"), "pom.xml still hardcodes jna-5.10.0.jar");
        assertFalse(pom.contains("gson-2.9.0.jar"), "pom.xml still hardcodes gson-2.9.0.jar");
        assertFalse(pom.matches("(?s).*lib/[a-zA-Z]+-[0-9][0-9.]*\\.jar.*"),
                "pom.xml must not reference versioned dependency jar file names");
    }

    @Test
    void pomSignsAllDependencyJarsViaFileSet() throws Exception {
        String pom = pomText();
        assertTrue(pom.contains("<signjar"), "pom.xml must sign dependencies");
        assertTrue(pom.contains("<fileset dir=\"${project.build.directory}/lib\" includes=\"*.jar\"/>"),
                "dependency signing must use a target/lib/*.jar fileset");
    }
}
