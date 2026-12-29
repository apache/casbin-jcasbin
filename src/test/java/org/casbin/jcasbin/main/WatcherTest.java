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

package org.casbin.jcasbin.main;

import org.casbin.jcasbin.persist.Watcher;
import org.casbin.jcasbin.persist.WatcherEx;
import org.casbin.jcasbin.persist.WatcherUpdatable;
import org.testng.Assert;
import org.testng.annotations.Test;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.same;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.testng.Assert.fail;

public class WatcherTest {
    public static class SampleWatcher implements Watcher {
        Consumer<String> callback;

        @Override
        public void setUpdateCallback(Runnable runnable) {
            callback = (s) -> {
                runnable.run();
            };
        }

        @Override
        public void setUpdateCallback(Consumer<String> func) {
            callback = func;
        }

        @Override
        public void update() {
            if (callback != null) {
                callback.accept("");
            }
        }
    }


    @Test
    public void testSetWatcher() {
        Enforcer enforcer = new Enforcer("examples/rbac_model.conf", TestUtil.copyPolicy("examples/rbac_policy.csv"));
        AtomicBoolean status = new AtomicBoolean(false);
        SampleWatcher thisIsTestWatcher = new SampleWatcher();
        enforcer.setWatcher(thisIsTestWatcher);
        enforcer.watcher.setUpdateCallback((s) -> {
            status.set(true);
        });
        enforcer.savePolicy();//calls watcher.Update()
        Assert.assertTrue(status.get());
    }

    private static <T extends Watcher> T attachWatcher(Enforcer enforcer, Class<T> type) {
        T watcher = mock(type);
        enforcer.setWatcher(watcher);
        clearInvocations(watcher); // Ignore callback registration during setup.
        return watcher;
    }

    @Test
    public void testWatcherExPolicyChanges() {
        Enforcer enforcer = new Enforcer("examples/rbac_model.conf", TestUtil.copyPolicy("examples/rbac_policy.csv"));
        WatcherEx watcher = attachWatcher(enforcer, WatcherEx.class);

        enforcer.savePolicy();
        verify(watcher).updateForSavePolicy(same(enforcer.getModel()));

        Assert.assertTrue(enforcer.addPolicy("admin", "data1", "read"));
        verify(watcher).updateForAddPolicy("p", "p", "admin", "data1", "read");
        Assert.assertFalse(enforcer.addPolicy("admin", "data1", "read"));

        Assert.assertTrue(enforcer.removePolicy("admin", "data1", "read"));
        verify(watcher).updateForRemovePolicy("p", "p", "admin", "data1", "read");
        Assert.assertFalse(enforcer.removePolicy("admin", "data1", "read"));

        Assert.assertTrue(enforcer.removeFilteredPolicy(1, "data1", "read"));
        verify(watcher).updateForRemoveFilteredPolicy("p", "p", 1, "data1", "read");
        verifyNoMoreInteractions(watcher);
    }

    @Test
    public void testWatcherExNamedGroupingChanges() {
        Enforcer enforcer = new Enforcer("examples/rbac_with_resource_roles_model.conf");
        WatcherEx watcher = attachWatcher(enforcer, WatcherEx.class);

        Assert.assertTrue(enforcer.addNamedGroupingPolicy("g2", "data1", "reports"));
        verify(watcher).updateForAddPolicy("g", "g2", "data1", "reports");
        Assert.assertTrue(enforcer.addNamedGroupingPolicy("g2", "data2", "reports"));
        verify(watcher).updateForAddPolicy("g", "g2", "data2", "reports");
        Assert.assertTrue(enforcer.removeNamedGroupingPolicy("g2", "data1", "reports"));
        verify(watcher).updateForRemovePolicy("g", "g2", "data1", "reports");
        Assert.assertTrue(enforcer.removeFilteredNamedGroupingPolicy("g2", 1, "reports"));
        verify(watcher).updateForRemoveFilteredPolicy("g", "g2", 1, "reports");
        verifyNoMoreInteractions(watcher);
    }

    private static List<List<String>> batchRules() {
        return Arrays.asList(Arrays.asList("admin", "data1", "read"), Arrays.asList("admin", "data2", "write"));
    }

    @Test
    public void testWatcherExBatchChanges() {
        Enforcer enforcer = new Enforcer("examples/rbac_model.conf");
        WatcherEx watcher = attachWatcher(enforcer, WatcherEx.class);

        Assert.assertTrue(enforcer.addPolicies(batchRules()));
        verify(watcher).updateForAddPolicies("p", "p", batchRules());
        Assert.assertTrue(enforcer.removePolicies(batchRules()));
        verify(watcher).updateForRemovePolicies("p", "p", batchRules());
        verifyNoMoreInteractions(watcher);
    }

    @Test
    public void testWatcherUpdatablePolicyChange() {
        Enforcer enforcer = new Enforcer("examples/rbac_model.conf", "examples/rbac_policy.csv");
        WatcherUpdatable watcher = attachWatcher(enforcer, WatcherUpdatable.class);
        List<String> oldRule = Arrays.asList("alice", "data1", "read");
        List<String> newRule = Arrays.asList("alice", "data2", "write");

        Assert.assertTrue(enforcer.updatePolicy(oldRule, newRule));
        verify(watcher).updateForUpdatePolicy(oldRule, newRule);
        Assert.assertFalse(enforcer.updatePolicy(oldRule, newRule));
        verifyNoMoreInteractions(watcher);
    }

    @Test
    public void testSelfModify() {
        Enforcer enforcer = new Enforcer("examples/rbac_model.conf", "examples/rbac_policy.csv");
        SampleWatcher thisIsTestWatcher = new SampleWatcher();
        enforcer.setWatcher(thisIsTestWatcher);
        AtomicInteger called = new AtomicInteger(-1);
        enforcer.watcher.setUpdateCallback((s) -> {
            called.set(1);
        });
        boolean r = enforcer.addPolicy("eva", "data", "read");//calls watcher.Update()
        if (!r) {
            fail("addPolicy error");
        }
        if (called.get() != 1) {
            fail("callback should be called");
        }
        //todo SelfAddPolicy
    }
}
