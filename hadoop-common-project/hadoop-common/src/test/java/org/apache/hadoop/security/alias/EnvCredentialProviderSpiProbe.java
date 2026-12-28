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

import java.nio.charset.StandardCharsets;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.io.Text;
import org.apache.hadoop.security.Credentials;
import org.apache.hadoop.security.UserGroupInformation;

/**
 * A minimal command line probe run by
 * {@code TestEnvironmentVariableCredentialProviderSpi} in a child JVM, to
 * exercise the environment variable credential provider through the real
 * ServiceLoader and {@link Configuration#getPassword(String)} in a process
 * with a controlled environment.
 *
 * Arguments: {@code <providerPath> <name> [<alias> <value>] [<clearText>]}.
 * The optional arguments are told apart by their count: a trailing
 * {@code alias value} pair is passed together, and {@code clearText} always
 * comes last.
 * <ul>
 * <li>{@code providerPath}: value set for the credential provider path.</li>
 * <li>{@code name}: the property resolved with
 * {@link Configuration#getPassword(String)}; it doubles as the alias, so it
 * is also the name of the environment variable to look up.</li>
 * <li>{@code alias} and {@code value}: when both are given, the secret is
 * merged into the credentials of the current UGI before reading, standing in
 * for a {@code user:///} provider in the path.</li>
 * <li>{@code clearText}: when given, set as the raw value of {@code name},
 * standing in for the clear text configuration fallback.</li>
 * </ul>
 *
 * Prints the resolved value, or {@code NULL}, and exits with code 0. On
 * failure prints the stack trace to stderr and exits with code 1.
 */
public class EnvCredentialProviderSpiProbe {

  public static void main(String[] args) {
    try {
      String providerPath = args[0];
      String name = args[1];
      String clearText = null;
      if (args.length == 3) {
        clearText = args[2];
      } else if (args.length == 4) {
        addUserSecret(args[2], args[3]);
      } else if (args.length == 5) {
        addUserSecret(args[2], args[3]);
        clearText = args[4];
      }
      Configuration conf = new Configuration(false);
      conf.set(CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH, providerPath);
      if (clearText != null) {
        conf.set(name, clearText);
      }
      char[] value = conf.getPassword(name);
      System.out.println(value == null ? "NULL" : new String(value));
      System.out.flush();
      System.exit(0);
    } catch (Exception e) {
      e.printStackTrace();
      System.exit(1);
    }
  }

  /**
   * Merges the secret into the credentials of the current UGI, where a
   * {@code user:///} provider built afterwards picks it up
   * ({@link UserGroupInformation#getCredentials()} hands out a copy, so the
   * secret must go through {@link UserGroupInformation#addCredentials}).
   */
  private static void addUserSecret(String alias, String value)
      throws Exception {
    Credentials credentials = new Credentials();
    credentials.addSecretKey(new Text(alias),
        value.getBytes(StandardCharsets.UTF_8));
    UserGroupInformation.getCurrentUser().addCredentials(credentials);
  }
}
