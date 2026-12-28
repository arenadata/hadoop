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

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeysPublic;

/**
 * A minimal command line probe run by {@code TestCredShell} in a child JVM,
 * to exercise the {@code check} command of {@link CredentialShell} against
 * the {@code env:///} provider in a process with a controlled environment:
 * the shell reads the environment of the JVM that runs it, which a test
 * cannot modify.
 *
 * Arguments: {@code <normalize> <alias> <value>}, where {@code normalize} is
 * {@code true} or {@code false} for
 * {@code hadoop.security.credential.provider.env.normalize-alias}. The probe
 * runs one {@code check <alias> -value <value> -provider env://} command and
 * exits with the exit code of the shell; the shell's output goes to the
 * stdout of this process. The shell names the outcome of the match without
 * echoing the value, so no secret value reaches the output.
 */
public class EnvCredentialProviderCredShellProbe {

  public static void main(String[] args) {
    try {
      Configuration conf = new Configuration(false);
      conf.setBoolean(CommonConfigurationKeysPublic
          .HADOOP_SECURITY_CREDENTIAL_PROVIDER_ENV_NORMALIZE_ALIAS,
          Boolean.parseBoolean(args[0]));
      CredentialShell shell = new CredentialShell();
      shell.setConf(conf);
      int rc = shell.run(new String[] {"check", args[1], "-value", args[2],
          "-provider", "env://"});
      System.out.flush();
      System.exit(rc);
    } catch (Exception e) {
      e.printStackTrace();
      System.exit(1);
    }
  }
}
