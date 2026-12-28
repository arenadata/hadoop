/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.hadoop.security.alias;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

/**
 * End-to-end tests for {@link EnvironmentVariableCredentialProvider} over the
 * real ServiceLoader: each test runs {@link EnvCredentialProviderSpiProbe} in
 * a child JVM whose environment is controlled, so that the variable backing
 * the {@code env:///} provider can be set, absent or blank per test.
 */
public class TestEnvironmentVariableCredentialProviderSpi {

  private static final String VAR = "RANGER_TEST_SECRET";
  private static final String ENV = "env:///";

  @Test
  public void testEnvValueWinsOverClearText() throws Exception {
    assertEquals("from-env", runProbe(ENV, VAR, "clear-text", null, null, "from-env"));
  }

  @Test
  public void testMissingVariableFallsBackToClearText() throws Exception {
    assertEquals("clear-text", runProbe(ENV, VAR, "clear-text", null, null, null));
  }

  @Test
  public void testBlankVariableFallsBackToClearText() throws Exception {
    assertEquals("clear-text", runProbe(ENV, VAR, "clear-text", null, null, " \t "));
  }

  @Test
  public void testEnvWinsOverLaterProvider() throws Exception {
    assertEquals("from-env",
        runProbe(ENV + ",user:///", VAR, "", VAR, "from-user", "from-env"));
  }

  @Test
  public void testBlankEnvYieldsToLaterProvider() throws Exception {
    assertEquals("from-user",
        runProbe(ENV + ",user:///", VAR, "", VAR, "from-user", " \t "));
  }

  @Test
  public void testBareEnvSchemeEndToEnd() throws Exception {
    assertEquals("from-env", runProbe("env://", VAR, "clear-text", null, null, "from-env"));
  }

  /**
   * Runs the probe in a child JVM and returns its trimmed stdout. The child
   * runs on the same classpath as this test but with a controlled copy of
   * the environment: {@value #VAR} is always removed and only set again when
   * {@code envValue} is not null. Fails, naming the child's stderr, when the
   * probe times out or exits with a non-zero code.
   */
  private static String runProbe(String providerPath, String name,
      String clearText, String userAlias, String userValue, String envValue)
      throws Exception {
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    command.add("-cp");
    command.add(System.getProperty("java.class.path"));
    command.add(EnvCredentialProviderSpiProbe.class.getName());
    command.add(providerPath);
    command.add(name);
    if (userAlias != null && userValue != null) {
      command.add(userAlias);
      command.add(userValue);
    }
    if (clearText != null) {
      command.add(clearText);
    }
    ProcessBuilder builder = new ProcessBuilder(command);
    builder.redirectErrorStream(false);
    Map<String, String> childEnv = builder.environment();
    childEnv.remove(VAR);
    if (envValue != null) {
      childEnv.put(VAR, envValue);
    }

    Process process = builder.start();
    StringBuilder stdout = new StringBuilder();
    StringBuilder stderr = new StringBuilder();
    Thread stdoutReader = drain(process.getInputStream(), stdout);
    Thread stderrReader = drain(process.getErrorStream(), stderr);
    stdoutReader.start();
    stderrReader.start();

    if (!process.waitFor(60, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      stderrReader.join(TimeUnit.SECONDS.toMillis(5));
      fail("probe did not exit within 60 seconds. stderr: " + stderr);
    }
    stdoutReader.join(TimeUnit.SECONDS.toMillis(5));
    stderrReader.join(TimeUnit.SECONDS.toMillis(5));

    String output = stdout.toString().trim();
    if (process.exitValue() != 0) {
      fail("probe exited with code " + process.exitValue()
          + ". stdout: " + output + ". stderr: " + stderr);
    }
    return output;
  }

  /**
   * Reads the stream into the builder on a daemon thread, so that the child
   * cannot block on a full pipe while the test waits for it to exit.
   */
  private static Thread drain(InputStream stream, StringBuilder into) {
    Thread reader = new Thread(() -> {
      try (BufferedReader lines = new BufferedReader(
          new InputStreamReader(stream, StandardCharsets.UTF_8))) {
        char[] chunk = new char[1024];
        int read;
        while ((read = lines.read(chunk)) != -1) {
          into.append(chunk, 0, read);
        }
      } catch (Exception ignored) {
        // the stream died with the process; keep what was collected
      }
    });
    reader.setDaemon(true);
    return reader;
  }
}
