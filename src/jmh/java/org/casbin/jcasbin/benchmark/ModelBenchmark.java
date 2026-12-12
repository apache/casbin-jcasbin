// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements. See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership. The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License. You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

package org.casbin.jcasbin.benchmark;

import org.casbin.jcasbin.main.Enforcer;
import org.casbin.jcasbin.util.BuiltInFunctions;
import org.casbin.jcasbin.util.Util;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(1)
public class ModelBenchmark {

    public static class TestResource {
        private final String name;
        private final String owner;

        public TestResource(String name, String owner) {
            this.name = name;
            this.owner = owner;
        }

        public String getName() {
            return name;
        }

        public String getOwner() {
            return owner;
        }
    }

    public static class TestSubject {
        private final String name;
        private final int age;

        public TestSubject(String name, int age) {
            this.name = name;
            this.age = age;
        }

        public String getName() {
            return name;
        }

        public int getAge() {
            return age;
        }
    }

    private static Enforcer newEnforcer(String modelPath, String policyPath) {
        Util.enableLog = false;
        return new Enforcer(modelPath, policyPath, false);
    }

    private static Enforcer newRbacEnforcer(int roles, int users) {
        Enforcer e = newEnforcer("examples/rbac_model.conf", "");
        List<List<String>> pPolicies = new ArrayList<>();
        for (int i = 0; i < roles; i++) {
            pPolicies.add(Arrays.asList("group" + i, "data" + i / 10, "read"));
        }
        e.addPolicies(pPolicies);
        List<List<String>> gPolicies = new ArrayList<>();
        for (int i = 0; i < users; i++) {
            gPolicies.add(Arrays.asList("user" + i, "group" + i / 10));
        }
        e.addGroupingPolicies(gPolicies);
        return e;
    }

    private static boolean rawEnforce(String sub, String obj, String act) {
        String[][] policy = {{"alice", "data1", "read"}, {"bob", "data2", "write"}};
        for (String[] rule : policy) {
            if (sub.equals(rule[0]) && obj.equals(rule[1]) && act.equals(rule[2])) {
                return true;
            }
        }
        return false;
    }

    @State(Scope.Benchmark)
    public static class Raw {
        String sub = "alice";
        String obj = "data1";
        String act = "read";
    }

    @State(Scope.Benchmark)
    public static class BasicModel {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/basic_model.conf", "examples/basic_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModel {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/rbac_model.conf", "examples/rbac_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelSizes {
        @Param({"small", "medium", "large"})
        String size;

        Enforcer e;
        Object[][] enforcements;
        int next;

        @Setup
        public void setup() {
            int roles;
            int resources;
            int users;
            if ("small".equals(size)) {
                roles = 100;
                resources = 10;
                users = 1000;
            } else if ("medium".equals(size)) {
                roles = 1000;
                resources = 100;
                users = 10000;
            } else {
                roles = 10000;
                resources = 1000;
                users = 100000;
            }

            e = newEnforcer("examples/rbac_model.conf", "");
            List<List<String>> pPolicies = new ArrayList<>();
            for (int i = 0; i < roles; i++) {
                pPolicies.add(Arrays.asList("group-has-a-very-long-name-" + i, "data-has-a-very-long-name-" + i % resources, "read"));
            }
            e.addPolicies(pPolicies);
            List<List<String>> gPolicies = new ArrayList<>();
            for (int i = 0; i < users; i++) {
                gPolicies.add(Arrays.asList("user-has-a-very-long-name-" + i, "group-has-a-very-long-name-" + i % roles));
            }
            e.addGroupingPolicies(gPolicies);

            enforcements = new Object[17][];
            for (int i = 0; i < enforcements.length; i++) {
                int userNum = users / enforcements.length * i;
                int roleNum = userNum % roles;
                int resourceNum = roleNum % resources;
                if (i % 2 == 0) {
                    resourceNum = (resourceNum + 1) % resources;
                }
                enforcements[i] = new Object[]{"user-has-a-very-long-name-" + userNum, "data-has-a-very-long-name-" + resourceNum, "read"};
            }
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelSmall {
        Enforcer e;

        @Setup
        public void setup() {
            e = newRbacEnforcer(100, 1000);
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelMedium {
        Enforcer e;

        @Setup
        public void setup() {
            e = newRbacEnforcer(1000, 10000);
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelLarge {
        Enforcer e;

        @Setup
        public void setup() {
            e = newRbacEnforcer(10000, 100000);
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelWithResourceRoles {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/rbac_with_resource_roles_model.conf", "examples/rbac_with_resource_roles_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelWithDomains {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/rbac_with_domains_model.conf", "examples/rbac_with_domains_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class ABACModel {
        Enforcer e;
        TestResource data1;

        @Setup
        public void setup() {
            e = newEnforcer("examples/abac_model.conf", "");
            data1 = new TestResource("data1", "alice");
        }
    }

    @State(Scope.Benchmark)
    public static class ABACRuleModel {
        Enforcer e;
        TestSubject sub;

        @Setup
        public void setup() {
            e = newEnforcer("examples/abac_rule_model.conf", "");
            sub = new TestSubject("alice", 18);
            for (int i = 0; i < 1000; i++) {
                e.addPolicy("r.sub.Age > 20", "data" + i, "read");
            }
        }
    }

    @State(Scope.Benchmark)
    public static class KeyMatchModel {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/keymatch_model.conf", "examples/keymatch_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelWithDeny {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/rbac_with_deny_model.conf", "examples/rbac_with_deny_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class PriorityModel {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/priority_model.conf", "examples/priority_policy.csv");
        }
    }

    @State(Scope.Benchmark)
    public static class RBACModelWithDomainPatternLarge {
        Enforcer e;

        @Setup
        public void setup() {
            e = newEnforcer("examples/performance/rbac_with_pattern_large_scale_model.conf", "examples/performance/rbac_with_pattern_large_scale_policy.csv");
            e.addNamedDomainMatchingFunc("g", "", BuiltInFunctions::keyMatch4);
            e.buildRoleLinks();
        }
    }

    @Benchmark
    public boolean raw(Raw s) {
        return rawEnforce(s.sub, s.obj, s.act);
    }

    @Benchmark
    public boolean basicModel(BasicModel s) {
        return s.e.enforce("alice", "data1", "read");
    }

    @Benchmark
    public boolean rbacModel(RBACModel s) {
        return s.e.enforce("alice", "data2", "read");
    }

    @Benchmark
    public boolean rbacModelSizes(RBACModelSizes s) {
        Object[] request = s.enforcements[s.next];
        s.next = (s.next + 1) % s.enforcements.length;
        return s.e.enforce(request);
    }

    @Benchmark
    public boolean rbacModelSmall(RBACModelSmall s) {
        return s.e.enforce("user501", "data9", "read");
    }

    @Benchmark
    public boolean rbacModelMedium(RBACModelMedium s) {
        return s.e.enforce("user5001", "data99", "read");
    }

    @Benchmark
    public boolean rbacModelLarge(RBACModelLarge s) {
        return s.e.enforce("user50001", "data999", "read");
    }

    @Benchmark
    public boolean rbacModelWithResourceRoles(RBACModelWithResourceRoles s) {
        return s.e.enforce("alice", "data1", "read");
    }

    @Benchmark
    public boolean rbacModelWithDomains(RBACModelWithDomains s) {
        return s.e.enforce("alice", "domain1", "data1", "read");
    }

    @Benchmark
    public boolean abacModel(ABACModel s) {
        return s.e.enforce("alice", s.data1, "read");
    }

    @Benchmark
    public boolean abacRuleModel(ABACRuleModel s) {
        return s.e.enforce(s.sub, "data100", "read");
    }

    @Benchmark
    public boolean keyMatchModel(KeyMatchModel s) {
        return s.e.enforce("alice", "/alice_data/resource1", "GET");
    }

    @Benchmark
    public boolean rbacModelWithDeny(RBACModelWithDeny s) {
        return s.e.enforce("alice", "data1", "read");
    }

    @Benchmark
    public boolean priorityModel(PriorityModel s) {
        return s.e.enforce("alice", "data1", "read");
    }

    @Benchmark
    public boolean rbacModelWithDomainPatternLarge(RBACModelWithDomainPatternLarge s) {
        return s.e.enforce("staffUser1001", "/orgs/1/sites/site001", "App001.Module001.Action1001");
    }
}
