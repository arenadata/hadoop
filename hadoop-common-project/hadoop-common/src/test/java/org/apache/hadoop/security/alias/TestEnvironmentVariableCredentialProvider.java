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

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Tests for {@link EnvironmentVariableCredentialProvider} backed by a
 * function standing in for the process environment.
 */
public class TestEnvironmentVariableCredentialProvider {

  private static EnvironmentVariableCredentialProvider provider(
      Map<String, String> env) {
    return new EnvironmentVariableCredentialProvider(env::get);
  }

  @Test
  public void testReturnsValueForKnownAlias() {
    Map<String, String> env = new HashMap<>();
    env.put("RANGER_OPENSEARCH_PASSWORD", "s3cr3t");
    CredentialProvider.CredentialEntry entry =
        provider(env).getCredentialEntry("RANGER_OPENSEARCH_PASSWORD");
    assertNotNull(entry);
    assertEquals("RANGER_OPENSEARCH_PASSWORD", entry.getAlias());
    assertArrayEquals("s3cr3t".toCharArray(), entry.getCredential());
  }

  @Test
  public void testMissingAliasReturnsNull() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("A", "v");
    CredentialProvider p = provider(env);
    assertNull(p.getCredentialEntry("no.such.variable"));
    assertNull(p.getCredentialEntry("a-b"));
    assertNull(p.getCredentialEntry("ключ"));
  }

  @Test
  public void testBlankValueIsAbsent() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("EMPTY", "");
    env.put("SPACES", "   ");
    env.put("TABS", "\t\n ");
    CredentialProvider p = provider(env);
    assertNull(p.getCredentialEntry("EMPTY"));
    assertNull(p.getCredentialEntry("SPACES"));
    assertNull(p.getCredentialEntry("TABS"));
  }

  @Test
  public void testUnicodeWhitespaceValueIsAbsent() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("NBSP", "\u00A0");
    env.put("ENS", "\u2000");
    env.put("LS", "\u2028");
    env.put("ENSPACED", " \u00A0 ");
    CredentialProvider p = provider(env);
    assertNull(p.getCredentialEntry("NBSP"));
    assertNull(p.getCredentialEntry("ENS"));
    assertNull(p.getCredentialEntry("LS"));
    assertNull(p.getCredentialEntry("ENSPACED"));
  }

  @Test
  public void testValueIsNotTrimmed() {
    Map<String, String> env = new HashMap<>();
    env.put("P", " p ");
    assertArrayEquals(" p ".toCharArray(),
        provider(env).getCredentialEntry("P").getCredential());
  }

  @Test
  public void testNullOrEmptyAliasDoesNotTouchSource() throws Exception {
    int[] calls = {0};
    CredentialProvider p = new EnvironmentVariableCredentialProvider(
        name -> { calls[0]++; return "v"; });
    assertNull(p.getCredentialEntry(null));
    assertNull(p.getCredentialEntry(""));
    assertEquals(0, calls[0]);
  }

  @Test
  public void testFreshCharArrayPerCall() throws Exception {
    Map<String, String> env = new HashMap<>();
    env.put("P", "value");
    CredentialProvider p = provider(env);
    p.getCredentialEntry("P").getCredential()[0] = 'X';
    assertArrayEquals("value".toCharArray(),
        p.getCredentialEntry("P").getCredential());
  }

  @Test
  public void testSourceFailurePropagates() {
    CredentialProvider p = new EnvironmentVariableCredentialProvider(
        name -> { throw new IllegalStateException("boom"); });
    assertThrows(IllegalStateException.class, () -> p.getCredentialEntry("P"));
  }

  @Test
  public void testEntryToStringHidesSecret() {
    Map<String, String> env = new HashMap<>();
    env.put("P", "s3cr3t");
    String rendered = provider(env).getCredentialEntry("P").toString();
    assertFalse(rendered.contains("s3cr3t"));
    assertTrue(rendered.contains("P"));
  }

  @Test
  public void testReadOnly() throws Exception {
    CredentialProvider p = provider(new HashMap<>());
    assertThrows(IOException.class,
        () -> p.createCredentialEntry("P", "v".toCharArray()));
    assertThrows(IOException.class, () -> p.deleteCredentialEntry("P"));
    assertTrue(p.getAliases().isEmpty());
    assertTrue(p.isTransient());
    assertFalse(p.needsPassword());
    p.flush();
    assertEquals("env:///", p.toString());
  }
}
