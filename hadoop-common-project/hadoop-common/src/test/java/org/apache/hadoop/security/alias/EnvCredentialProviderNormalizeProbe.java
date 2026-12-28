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

import java.net.URI;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeysPublic;

/**
 * A minimal command line probe run by
 * {@code TestEnvironmentVariableCredentialProviderSpi} in a child JVM, to
 * exercise the optional alias normalisation of the {@code env:///} provider
 * through the real ServiceLoader and {@link Configuration#getPassword(String)}
 * in a process with a controlled environment.
 *
 * Arguments: either {@code factory-null-conf <name>} for the factory mode,
 * or {@code <providerPath> <name> [<storePath>]} for the normalisation mode.
 * In the factory mode, the probe creates an {@code env:///} provider with
 * {@link EnvironmentVariableCredentialProvider.Factory#createProvider} and a
 * {@code null} configuration, resolves {@code name} through it and prints
 * the resolved value or {@code NULL}; a parent test asserts that a null
 * configuration behaves as the default, that is, without normalisation. In
 * the normalisation mode, the probe resolves {@code name} against three
 * independent configurations that differ only in the value of
 * {@code hadoop.security.credential.provider.env.normalize-alias}: absent,
 * {@code true} and {@code false}, and prints the three resolved values
 * joined with commas, or {@code NULL} for a value that is not resolved. When
 * {@code storePath} is given, a JCEKS store holding an entry {@code name} is
 * created at that path before the lookups. The environment of this process
 * holds no {@code HADOOP_CREDSTORE_PASSWORD}, so the store is written with
 * the default store password, and the lookups below open it with the same
 * default, regardless of the password variable in the parent environment.
 *
 * In both modes no clear text value is set, so a {@code NULL} outcome always
 * means that no provider resolved the alias. The probe exits with code 0;
 * on failure prints the stack trace to stderr and exits with code 1.
 */
public class EnvCredentialProviderNormalizeProbe {

  public static void main(String[] args) {
    try {
      if ("factory-null-conf".equals(args[0])) {
        System.out.println(factoryNullConfOutcome(args[1]));
      } else {
        String providerPath = args[0];
        String name = args[1];
        if (args.length > 2) {
          createStoreEntry(args[2], name);
        }
        String[] outcomes = new String[3];
        for (int i = 0; i < outcomes.length; i++) {
          Configuration conf = new Configuration(false);
          conf.set(CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH,
              providerPath);
          if (i == 1) {
            conf.setBoolean(CommonConfigurationKeysPublic
                .HADOOP_SECURITY_CREDENTIAL_PROVIDER_ENV_NORMALIZE_ALIAS,
                true);
          } else if (i == 2) {
            conf.setBoolean(CommonConfigurationKeysPublic
                .HADOOP_SECURITY_CREDENTIAL_PROVIDER_ENV_NORMALIZE_ALIAS,
                false);
          }
          char[] value = conf.getPassword(name);
          outcomes[i] = value == null ? "NULL" : new String(value);
        }
        System.out.println(String.join(",", outcomes));
      }
      System.out.flush();
      System.exit(0);
    } catch (Exception e) {
      e.printStackTrace();
      System.exit(1);
    }
  }

  /**
   * Resolves {@code name} through a provider built by the factory with a
   * {@code null} configuration, and returns the resolved value or
   * {@code NULL}.
   */
  private static String factoryNullConfOutcome(String name) throws Exception {
    CredentialProvider provider =
        new EnvironmentVariableCredentialProvider.Factory()
            .createProvider(URI.create("env:///"), null);
    CredentialProvider.CredentialEntry entry =
        provider.getCredentialEntry(name);
    return entry == null ? "NULL" : new String(entry.getCredential());
  }

  /**
   * Creates the JCEKS store at {@code storePath} with a single entry
   * {@code name} resolved to {@code from-jceks}. The store must not exist
   * yet. The environment of this process holds no
   * {@code HADOOP_CREDSTORE_PASSWORD}, so the store is written with the
   * default store password, and the lookups below open it with the same
   * default.
   */
  private static void createStoreEntry(String storePath, String name)
      throws Exception {
    Configuration conf = new Configuration(false);
    conf.set(CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH,
        "jceks://file" + storePath);
    CredentialProvider store =
        CredentialProviderFactory.getProviders(conf).get(0);
    store.createCredentialEntry(name, "from-jceks".toCharArray());
    store.flush();
  }
}
