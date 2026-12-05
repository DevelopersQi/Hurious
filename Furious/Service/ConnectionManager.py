# Copyright (C) 2024–present  Loren Eteval & contributors <loren.eteval@proton.me>
#
# This file is part of Furious.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Coordinate proxy cores, TUN mode, DNS, and platform routing."""

from __future__ import annotations

from Furious.Frozenlib import (
    APPLICATION_TUN2SOCKS_DEVICE_NAME,
    AppSettings,
    APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
    APPLICATION_TUN2SOCKS_INTERFACE_DNS_ADDRESS,
    APPLICATION_TUN2SOCKS_IP_ADDRESS,
    APPLICATION_TUN2SOCKS_NETWORK_INTERFACE_NAME,
    Mixins,
    PLATFORM,
    PySide6Legacy,
    SystemRoutingTable,
    SystemRuntime,
    isValidIPAddress,
    parseHostPort,
)
from Furious.Interface import CoreRuntime, RuntimeExit, RuntimeStartError
from Furious.Models import CoreConfiguration, ServerProfile
from Furious.Repository import Storage
from Furious.Plugins import (
    CoreRuntimeStartup,
    PreparedRuntime,
    TUNPreparationError,
    TUNUnavailableError,
    getPluginRegistry,
)
from Furious.Qt.Signals import connectWeakly, singleShotWeakly
from Furious.Service.DnsResolver import DnsResolver
from Furious.Core.Tun2socks import Tun2socks
from Furious.Frozenlib.SystemNetwork import resolvePrimaryAdapterInterfaceName
from Furious.Service.RuntimeLease import RuntimeEventRouter, RuntimeLease
from Furious.Service.WfpRuntimeSnapshot import (
    WfpRuntimeSnapshot,
    collect_live_proxy_process_ids,
)
from Furious.Service.WfpIpcController import WfpIpcController
from Furious.Service.WfpIpcClient import pack_application_routing_policy
from Furious.Service.WfpEndpointConfig import (
    UDP_WFP_REDIRECT_EXPERIMENTAL_ENABLED,
    build_endpoint_config,
)

from typing import Callable, Tuple, Union
from dataclasses import dataclass, field
from enum import Enum

from PySide6 import QtCore, QtNetwork
import os
import logging
import tempfile
import functools
import sys
import time

__all__ = ['ConnectionManager', 'ConnectionStartOperation', 'ConnectionStartStage']

logger = logging.getLogger(__name__)
WINDOWS_TUN_DNS_ERROR = 'Could not configure DNS for the Tun2socks adapter.'


@dataclass
class _ConnectionStartAttempt:
    """Track resources acquired by one connection startup attempt."""

    manager: 'ConnectionManager'
    runtimeConfiguration: CoreConfiguration | ServerProfile
    leases: list[RuntimeLease] = field(default_factory=list)
    nativeTUNHandled: bool = False
    applicationTun2socks: bool = False
    committed: bool = False

    @property
    def runtimes(self):
        """Return an ordered execution-resource snapshot for this attempt."""
        return [lease.runtime for lease in self.leases]

    def ownRuntime(self, runtime: CoreRuntime | None, router=None):
        """Retain one exact runtime lease until the attempt commits."""
        if runtime is None:
            return None

        router = router or RuntimeEventRouter()
        lease = RuntimeLease(runtime, router)

        self.leases.append(lease)

        return lease

    def rollback(self, message: str = '') -> bool:
        """Release this attempt's resources in reverse acquisition order."""
        if message:
            logger.error(message)

        if self.committed:
            return False

        for lease in reversed(self.leases):
            lease.release()

        self.leases.clear()

        return False

    def commit(self, exitCallback=None):
        """Atomically transfer acquired runtimes to the manager lifecycle."""
        if self.committed:
            return

        for lease in self.leases:
            lease.commit(exitCallback)

        self.manager._leases.extend(self.leases)
        self.leases.clear()
        self.manager._advanceWfpRuntimeGeneration()

        self.committed = True


def getUserTUNSettings(*args, **kwargs):
    """Return one user-defined TUN setting or its fallback value."""
    return Storage.UserTUNSettings().get(*args, **kwargs)


(
    userPrimaryAdapterInterfaceName,
    userPrimaryAdapterInterfaceIP,
    userDefaultPrimaryGatewayIP,
    userTunAdapterInterfaceDNS,
    userBypassTUNAdapterInterfaceIP,
    userDisablePrimaryAdapterInterfaceDNS,
    userTcpSendBufferSize,
    userTcpReceiveBufferSize,
    userTcpAutoTuning,
) = (
    functools.partial(getUserTUNSettings, 'primaryAdapterInterfaceName', ''),
    functools.partial(getUserTUNSettings, 'primaryAdapterInterfaceIP', ''),
    functools.partial(getUserTUNSettings, 'defaultPrimaryGatewayIP', ''),
    functools.partial(getUserTUNSettings, 'tunAdapterInterfaceDNS', ''),
    functools.partial(getUserTUNSettings, 'bypassTUNAdapterInterfaceIP', ''),
    functools.partial(getUserTUNSettings, 'disablePrimaryAdapterInterfaceDNS', 'True'),
    functools.partial(getUserTUNSettings, 'tcpSendBufferSize', 1),
    functools.partial(getUserTUNSettings, 'tcpReceiveBufferSize', 1),
    functools.partial(getUserTUNSettings, 'tcpAutoTuning', 'True'),
)


class ConnectionStartStage(Enum):
    """Describe the active stage of one connection startup transaction."""

    Pending = 'pending'
    Preparing = 'preparing'
    StartingPrimary = 'starting-primary'
    WaitingPrimary = 'waiting-primary'
    PreparingTUN = 'preparing-tun'
    ResolvingTUNAddress = 'resolving-tun-address'
    WaitingTUNDevice = 'waiting-tun-device'
    StartingTUNRuntime = 'starting-tun-runtime'
    WaitingTUNRuntime = 'waiting-tun-runtime'
    ApplyingHostNetwork = 'applying-host-network'
    Committing = 'committing'
    Succeeded = 'succeeded'
    Failed = 'failed'
    Cancelled = 'cancelled'


class _RuntimeReadinessProbe(QtCore.QObject):
    """Observe an optional local endpoint without competing with runtime exits."""

    ready = QtCore.Signal()
    failed = QtCore.Signal(str)

    def __init__(self, runtime, startup, parent=None):
        """Initialize a bounded readiness observer."""
        super().__init__(parent)

        self._runtime = runtime
        self._startup = startup
        self._terminal = False
        self._host = ''
        self._port = 0

        self._elapsed = QtCore.QElapsedTimer()
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(max(int(startup.retryInterval), 1))

        connectWeakly(self._timer.timeout, self, '_poll')

        self._socket = QtNetwork.QTcpSocket(self)

        connectWeakly(self._socket.connected, self, '_connected')

    def start(self):
        """Begin observing without blocking or nesting the Qt event loop."""
        if self._terminal or self._timer.isActive():
            return

        if self._startup.endpoint:
            try:
                self._host, port = parseHostPort(self._startup.endpoint)
                self._port = int(port)
            except Exception:
                # Any non-exit exceptions

                self._finishFailed(
                    f'invalid runtime readiness endpoint: '
                    f'{self._startup.endpoint!r}'
                )

                return

        self._elapsed.start()
        self._timer.start()
        self._poll()

    def _runtimeIsRunning(self):
        """Require the exact runtime owned by this attempt to remain alive."""
        try:
            return bool(self._runtime.isRunning())
        except Exception:
            # A broken liveness probe must never be interpreted as readiness.
            logger.exception('failed to inspect core runtime liveness')
            return False

    def _runtimeExitDetails(self):
        """Return the runtime's terminal diagnostic when startup exits early."""
        event = getattr(self._runtime, 'lastExit', None)
        if event is None:
            return 'core process is not running'
        details = str(getattr(event, 'details', '') or '')
        message = str(getattr(event, 'message', '') or '')
        diagnostic = '; '.join(value for value in (message, details) if value)
        return diagnostic or 'core process is not running'

    def _poll(self):
        """Retry endpoint connection and enforce the startup deadline."""
        if self._terminal:
            return

        # A listening local port is not proof that this attempt's core started:
        # it may belong to another process left on the same configured port.
        # Check the exact runtime before accepting any endpoint response.
        if not self._runtimeIsRunning():
            self._finishFailed(
                'core process exited before readiness: '
                + self._runtimeExitDetails()
            )
            return

        timeout = max(int(self._startup.timeout), 1)

        if self._elapsed.isValid() and self._elapsed.elapsed() >= timeout:
            if self._startup.endpoint:
                self._finishFailed('core readiness check timed out')
            else:
                self._finishReady()

            return

        if (
            self._startup.endpoint
            and self._socket.state()
            is QtNetwork.QAbstractSocket.SocketState.UnconnectedState
        ):
            self._socket.connectToHost(self._host, self._port)

    def _connected(self):
        """Accept the endpoint only while this attempt's core is still alive."""
        if not self._runtimeIsRunning():
            self._finishFailed(
                'core process exited before readiness: '
                + self._runtimeExitDetails()
            )
            return
        self._finishReady()

    def _finishReady(self):
        """Publish readiness exactly once."""
        if self._terminal:
            return

        self._terminal = True
        self._timer.stop()
        self._socket.abort()

        self.ready.emit()

    def _finishFailed(self, message):
        """Publish startup failure exactly once."""
        if self._terminal:
            return

        self._terminal = True
        self._timer.stop()
        self._socket.abort()

        self.failed.emit(str(message))

    def cancel(self):
        """Stop all probe resources without publishing a stale result."""
        if self._terminal:
            return

        self._terminal = True
        self._timer.stop()
        self._socket.abort()


class _ConditionProbe(QtCore.QObject):
    """Poll one host condition through a bounded parent-owned Qt timer."""

    finished = QtCore.Signal(bool)

    def __init__(self, predicate, description, timeout=10000, parent=None):
        """Initialize an idle condition observer."""
        super().__init__(parent)

        self._predicate = predicate
        self._description = description
        self._timeout = max(int(timeout), 1)
        self._terminal = False

        self._elapsed = QtCore.QElapsedTimer()
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(100)

        connectWeakly(self._timer.timeout, self, '_poll')

    def start(self):
        """Begin polling the condition."""
        if self._terminal or self._timer.isActive():
            return

        self._elapsed.start()
        self._timer.start()
        self._poll()

    def _poll(self):
        """Publish the first successful observation or one timeout."""
        if self._terminal:
            return

        try:
            ready = bool(self._predicate())
        except Exception as ex:
            # Any non-exit exceptions

            logger.error(f'failed to inspect {self._description}: {ex}')

            ready = False

        if ready:
            logger.info(f'find {self._description} success')

            self._finish(True)
        elif self._elapsed.isValid() and self._elapsed.elapsed() >= self._timeout:
            logger.error(f'find {self._description} failed')

            self._finish(False)

    def _finish(self, success):
        """Publish exactly one terminal condition result."""
        if self._terminal:
            return

        self._terminal = True
        self._timer.stop()

        self.finished.emit(bool(success))

    def cancel(self):
        """Stop polling without publishing a stale result."""
        if self._terminal:
            return

        self._terminal = True
        self._timer.stop()


class ConnectionStartOperation(QtCore.QObject):
    """Own one cancellable, staged connection startup transaction."""

    succeeded = QtCore.Signal(object)
    failed = QtCore.Signal(object, str, str)
    cancelled = QtCore.Signal(object)
    stageChanged = QtCore.Signal(object)

    def __init__(
        self,
        manager,
        generation,
        config,
        routing,
        *,
        exitCallback=None,
        msgCallbackCore=None,
        msgCallbackTUN_=None,
        deepcopy=True,
        proxyModeOnly=False,
        log=True,
        options=None,
        parent=None,
    ):
        """Initialize an operation without starting any resource."""
        super().__init__(parent)

        self.manager = manager
        self.generation = generation
        self.routing = routing
        self.exitCallback = exitCallback
        self.msgCallbackCore = msgCallbackCore
        self.msgCallbackTUN_ = msgCallbackTUN_
        self.proxyModeOnly = proxyModeOnly
        self.log = log
        self.options = dict(options or {})

        self.attempt = _ConnectionStartAttempt(
            manager, manager._runtimeConfiguration(config, deepcopy)
        )

        self.stage = ConnectionStartStage.Pending

        self._terminal = False
        self._readinessProbe = None
        self._conditionProbe = None
        self._conditionContinuation = ''
        self._dnsOperation = None
        self._tun = None
        self._startTUN = None
        self._gateway = None
        self._interface = None

    def _isCurrent(self):
        """Return whether this generation still owns manager startup."""
        return (
            not self._terminal
            and self.manager._activeStartOperation is self
            and self.manager._startGeneration == self.generation
        )

    def _setStage(self, stage):
        """Publish one observable startup stage."""
        if self.stage is stage:
            return

        self.stage = stage
        self.stageChanged.emit(stage)

    def _resume(self, methodName):
        """Run one named continuation and translate exceptions into rollback."""
        if not self._isCurrent():
            return

        try:
            getattr(self, methodName)()
        except Exception as ex:
            # Any non-exit exceptions

            self._fail('', str(ex))

    def start(self):
        """Start the semantic transaction after observers are connected."""
        if not self._isCurrent() or self.stage is not ConnectionStartStage.Pending:
            return

        self._setStage(ConnectionStartStage.Preparing)

        configcopy = self.attempt.runtimeConfiguration

        try:
            (
                self.attempt.nativeTUNHandled,
                self.attempt.applicationTun2socks,
            ) = self.manager._prepareTUNPolicy(configcopy, self.proxyModeOnly)
        except TUNPreparationError as ex:
            self.manager._lastStartError = str(ex)
            self._fail(str(ex), 'native TUN preparation failed')

            return
        except Exception as ex:
            # Any non-exit exceptions

            self._fail('', str(ex))

            return

        self._resume('_startPrimary')

    def _startPrimary(self):
        """Construct and launch the primary runtime under attempt ownership."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.StartingPrimary)

        router = RuntimeEventRouter()

        try:
            launch = getPluginRegistry().createCoreRuntime(
                self.attempt.runtimeConfiguration,
                self.routing,
                exitCallback=router.publish,
                messageCallback=self.msgCallbackCore,
                proxyModeOnly=self.proxyModeOnly,
                log=self.log,
                **self.options,
            )
        except Exception as ex:
            # Any non-exit exceptions

            self._fail('', str(ex))

            return

        if not isinstance(launch, PreparedRuntime):
            self._fail('', 'no core runtime is available for this configuration')

            return

        runtime = launch.runtime

        router.attach(runtime, self)

        self.attempt.ownRuntime(runtime, router)

        try:
            launch.start()
        except RuntimeStartError as ex:
            self._fail(ex.message, ex.details)

            return
        except Exception as ex:
            # Any non-exit exceptions

            self._fail(self._runtimeStartMessage(runtime), str(ex))

            return

        if launch.readiness is None:
            self._resume('_afterPrimaryReady')
        else:
            self._observeRuntime(
                runtime,
                launch.readiness,
                '_afterPrimaryReady',
                ConnectionStartStage.WaitingPrimary,
            )

    def _observeRuntime(self, runtime, startup, continuation, stage):
        """Observe runtime readiness and resume through a named method."""
        if not self._isCurrent():
            return

        self._setStage(stage)
        self._conditionContinuation = continuation

        probe = _RuntimeReadinessProbe(runtime, startup, parent=self)

        self._readinessProbe = probe

        connectWeakly(probe.ready, self, '_runtimeReady')
        connectWeakly(probe.failed, self, '_runtimeReadinessFailed')

        probe.start()

    def _runtimeReady(self):
        """Confirm the observed runtime and resume its continuation."""
        if not self._isCurrent() or self._readinessProbe is None:
            return

        probe = self._readinessProbe
        runtime = probe._runtime
        continuation = self._conditionContinuation

        self._readinessProbe = None
        self._conditionContinuation = ''

        probe.deleteLater()

        self._resume(continuation)

    def _runtimeReadinessFailed(self, message):
        """Fail the transaction when a readiness observer reaches terminal."""
        if not self._isCurrent() or self._readinessProbe is None:
            return

        probe = self._readinessProbe
        runtime = probe._runtime

        # A typed exit is authoritative even if a runtime's liveness probe
        # briefly reports a stale state while its terminal event is queued.
        # Check it before deciding whether this is merely a readiness failure.
        event = getattr(runtime, 'lastExit', None)
        if event is not None:
            self.runtimeExited(runtime, event)
            return

        if not runtime.isRunning():
            # Some launch failures do not publish an exit event. In that case
            # fail immediately rather than waiting for a callback that may
            # never arrive.
            message = (
                'core process exited before readiness: '
                + probe._runtimeExitDetails()
            )

        self._readinessProbe = None
        self._conditionContinuation = ''

        self._fail('Failed to start core', message)

    def _afterPrimaryReady(self):
        """Continue into application TUN or commit a proxy-only startup."""
        if not self._isCurrent():
            return

        if self.attempt.applicationTun2socks:
            self._beginApplicationTun()
        else:
            self._commit()

    def runtimeExited(self, runtime, event: RuntimeExit):
        """Abort on one typed exit while this attempt owns the runtime."""
        if not self._isCurrent():
            return

        details = (
            f'{runtime.name()} exited during {self.stage.value} with code '
            f'{event.code}; reason={event.reason.value}'
        )
        if event.details:
            details = f'{details}\n{event.details}'

        self._fail(event.message, details)

    def _beginApplicationTun(self):
        """Acquire tun2socks and preserve the platform's startup ordering."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.PreparingTUN)

        configcopy = self.attempt.runtimeConfiguration

        if PLATFORM == 'Windows':
            SystemRoutingTable.delete(
                '0.0.0.0',
                APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
            )

        userGateway = userDefaultPrimaryGatewayIP()
        userInterfaceIP = userPrimaryAdapterInterfaceIP()

        if userGateway and userInterfaceIP:
            logger.info(
                f'got user defined TUN settings. '
                f'\'DefaultPrimaryGatewayIP\': {userGateway}. '
                f'\'PrimaryAdapterInterfaceIP\': {userInterfaceIP}'
            )

            self._gateway, self._interface = userGateway, userInterfaceIP
        else:
            logger.info(
                'automatically fetching TUN settings: '
                '\'DefaultPrimaryGatewayIP\' and '
                '\'PrimaryAdapterInterfaceIP\''
            )

            defaultGateway = SystemRoutingTable.getDefaultGateway()

            if PLATFORM == 'Darwin':
                defaultGateway = list(
                    filter(
                        lambda item: (item != APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS),
                        defaultGateway,
                    )
                )

            if len(defaultGateway) != 1:
                self._fail('', f'bad default gateway: {defaultGateway}')

                return

            if PLATFORM in ('Windows', 'Linux'):
                self._gateway, self._interface = defaultGateway[0]
            elif PLATFORM == 'Darwin':
                self._gateway, self._interface = defaultGateway[0], None
            else:
                self._fail('', f'unrecognized platform: {PLATFORM}')

                return

        tcpSendBufferSize = userTcpSendBufferSize()
        tcpReceiveBufferSize = userTcpReceiveBufferSize()
        tcpAutoTuning = userTcpAutoTuning() == 'True'
        if PLATFORM == 'Linux':
            interfaceArg = self._interface
        elif PLATFORM == 'Darwin':
            interfaceArg = (
                resolvePrimaryAdapterInterfaceName(userPrimaryAdapterInterfaceName())
                or APPLICATION_TUN2SOCKS_NETWORK_INTERFACE_NAME
            )
        else:
            interfaceArg = APPLICATION_TUN2SOCKS_NETWORK_INTERFACE_NAME

        router = RuntimeEventRouter()
        tun = Tun2socks(
            APPLICATION_TUN2SOCKS_DEVICE_NAME,
            interfaceArg,
            'error',
            f'socks5://{configcopy.socksProxy()}',
            '',
            f'{tcpSendBufferSize}MB',
            f'{tcpReceiveBufferSize}MB',
            tcpAutoTuning,
            exitCallback=router.publish,
            msgCallback=self.msgCallbackTUN_,
        )
        router.attach(tun, self)

        self._tun = tun
        self.attempt.ownRuntime(tun, router)
        self._startTUN = tun.start

        if PLATFORM != 'Linux':
            self._setStage(ConnectionStartStage.StartingTUNRuntime)

            try:
                self._startTUN()
            except RuntimeStartError as ex:
                self._fail(ex.message, ex.details)

                return

        if PLATFORM == 'Darwin':
            self._observeRuntime(
                tun,
                CoreRuntimeStartup(),
                '_prepareTunBypass',
                ConnectionStartStage.WaitingTUNRuntime,
            )
        else:
            self._resume('_prepareTunBypass')

    def _prepareTunBypass(self):
        """Prepare remote-server bypass routes without blocking for DNS."""
        if not self._isCurrent():
            return

        bypassTUN = userBypassTUNAdapterInterfaceIP()

        if bypassTUN:
            for bypass in bypassTUN.split(','):
                bypass = bypass.strip()

                if not isValidIPAddress(bypass):
                    SystemRoutingTable.managedRoutes.clear()

                    self._fail(
                        '',
                        f'invalid IP address when processing user TUN '
                        f'bypass settings: {bypass}',
                    )

                    return

                logger.info(f'processing user TUN bypass IP: {bypass}')

                SystemRoutingTable.managedRoutes.append([bypass, self._gateway])

            self._resume('_continueTunPlatform')

            return

        address = self.attempt.runtimeConfiguration.remoteAddress()

        if isValidIPAddress(address):
            SystemRoutingTable.managedRoutes.append([address, self._gateway])

            self._resume('_continueTunPlatform')

            return

        self._setStage(ConnectionStartStage.ResolvingTUNAddress)

        resolver = self.manager._connectionDnsResolver()
        resolver.configureHttpProxy(self.attempt.runtimeConfiguration.httpProxy())

        operation = resolver.resolveAsync(address, parent=self)

        self._dnsOperation = operation

        connectWeakly(operation.finished, self, '_tunAddressResolved')

        operation.start()

    def _tunAddressResolved(self, error, resolved):
        """Resume TUN setup after event-driven remote-address resolution."""
        if not self._isCurrent():
            return

        operation = self._dnsOperation

        self._dnsOperation = None

        if operation is not None:
            operation.deleteLater()

        if error:
            SystemRoutingTable.managedRoutes.clear()

            self._fail(
                '',
                f'DNS resolution failed: '
                f'{self.attempt.runtimeConfiguration.remoteAddress()}',
            )

            return

        for address in resolved:
            SystemRoutingTable.managedRoutes.append([address, self._gateway])

        self._resume('_continueTunPlatform')

    def _continueTunPlatform(self):
        """Continue with the platform-specific TUN stage."""
        if PLATFORM == 'Windows':
            self._waitForTunDevice(
                functools.partial(
                    SystemRoutingTable.WIN32IpconfigFindContent,
                    APPLICATION_TUN2SOCKS_DEVICE_NAME,
                ),
                '_applyWindowsTun',
            )
        elif PLATFORM == 'Darwin':
            self._applyDarwinTun()
        elif PLATFORM == 'Linux':
            self._prepareLinuxTun()
        else:
            self._fail('', f'unrecognized platform: {PLATFORM}')

    def _waitForTunDevice(self, predicate, continuation):
        """Wait for one platform TUN device through a Qt timer."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.WaitingTUNDevice)
        self._conditionContinuation = continuation

        probe = _ConditionProbe(
            predicate,
            f'TUN device {APPLICATION_TUN2SOCKS_DEVICE_NAME!r}',
            parent=self,
        )

        self._conditionProbe = probe

        connectWeakly(probe.finished, self, '_tunDeviceObserved')

        probe.start()

    def _tunDeviceObserved(self, success):
        """Resume after one device observation reaches terminal."""
        if not self._isCurrent() or self._conditionProbe is None:
            return

        probe = self._conditionProbe
        continuation = self._conditionContinuation

        self._conditionProbe = None
        self._conditionContinuation = ''

        probe.deleteLater()

        if not success:
            self._fail('', 'TUN device did not become ready')

            return

        self._resume(continuation)

    def _applyWindowsTun(self):
        """Apply Windows DNS, gateway, and route mutations after readiness."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.ApplyingHostNetwork)

        if not self.manager._configureWindowsTunAdapterDNS():
            self._fail(WINDOWS_TUN_DNS_ERROR)

            return

        userInterfaceName = userPrimaryAdapterInterfaceName()
        alias = (
            userInterfaceName
            if userInterfaceName
            else SystemRoutingTable.WIN32GetInterfaceAliasByIP(self._interface)
        )

        if alias:

            def _windowsCleanup(_alias):
                SystemRoutingTable.WIN32SetInterfaceDNS(_alias)
                SystemRoutingTable.WIN32FlushDNSCache()

            self._tun.cleanup = functools.partial(_windowsCleanup, alias)

            if userDisablePrimaryAdapterInterfaceDNS() != 'False':
                SystemRoutingTable.WIN32SetInterfaceDNS(
                    alias,
                    '127.0.0.1',
                    False,
                )

        SystemRoutingTable.addRelations()
        SystemRoutingTable.setDeviceGateway(
            APPLICATION_TUN2SOCKS_DEVICE_NAME,
            APPLICATION_TUN2SOCKS_IP_ADDRESS,
            APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
        )
        SystemRoutingTable.WIN32FlushDNSCache()

        self._commit()

    def _applyDarwinTun(self):
        """Apply macOS DNS, gateway, and route mutations after startup."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.ApplyingHostNetwork)

        for address in [
            *list(f'{2 ** (8 - index)}.0.0.0/{index}' for index in range(8, 0, -1)),
            '198.18.0.0/15',
        ]:
            SystemRoutingTable.managedRoutes.append(
                [address, APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS]
            )

        servers = SystemRoutingTable.DarwinGetDNSServers()

        def _darwinCleanup(_servers):
            for service, dnsserver in _servers:
                SystemRoutingTable.DarwinSetDNSServers(service, dnsserver)

        self._tun.cleanup = functools.partial(_darwinCleanup, servers)

        interfaceDNS = (
            userTunAdapterInterfaceDNS() or APPLICATION_TUN2SOCKS_INTERFACE_DNS_ADDRESS
        )

        for service, _dnsserver in servers:
            SystemRoutingTable.DarwinSetDNSServers(service, interfaceDNS)

        SystemRoutingTable.setDeviceGateway(
            APPLICATION_TUN2SOCKS_DEVICE_NAME,
            APPLICATION_TUN2SOCKS_IP_ADDRESS,
            APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
        )
        SystemRoutingTable.addRelations()

        self._commit()

    def _prepareLinuxTun(self):
        """Create Linux TUN and routes before starting tun2socks."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.ApplyingHostNetwork)

        def _linuxCleanup():
            SystemRoutingTable.LinuxDeleteTUNDevice(APPLICATION_TUN2SOCKS_DEVICE_NAME)

        self._tun.cleanup = _linuxCleanup

        commandBringUpTUN = ''

        if not SystemRoutingTable.LinuxFindTUNDevice(APPLICATION_TUN2SOCKS_DEVICE_NAME):
            commandBringUpTUN = (
                f'ip tuntap add mode tun dev '
                f'{APPLICATION_TUN2SOCKS_DEVICE_NAME}\n'
                f'ip addr add 10.10.10.10/24 dev '
                f'{APPLICATION_TUN2SOCKS_DEVICE_NAME}\n'
                f'ip link set dev {APPLICATION_TUN2SOCKS_DEVICE_NAME} up'
            )

        commandAddDefaultRoute = (
            f'ip route add default dev {APPLICATION_TUN2SOCKS_DEVICE_NAME} ' 'metric 5'
        )

        def route(source, destination):
            return f'{source} via {destination} dev {self._interface}'

        iproute = SystemRoutingTable.LinuxGetIpRoute()
        commandBypass = '\n'.join(
            f'ip route add {route(sourceIP, destinationIP)}'
            for sourceIP, destinationIP in SystemRoutingTable.managedRoutes
            if iproute.find(route(sourceIP, destinationIP)) == -1
        )

        tempdir = os.environ.get('TMPDIR') if SystemRuntime.flatpakID() else None

        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            suffix='.sh',
            dir=tempdir,
            delete=True,
        ) as file:
            file.write(
                '\n'.join(
                    filter(
                        bool,
                        [
                            commandBringUpTUN,
                            commandAddDefaultRoute,
                            commandBypass,
                        ],
                    )
                )
            )
            file.flush()

            if not SystemRoutingTable.LinuxExecutePrivilegedScript(
                file.name,
                shell='bash',
            ):
                self._fail('', 'failed to configure Linux TUN routes')

                return

        self._waitForTunDevice(
            functools.partial(
                SystemRoutingTable.LinuxFindTUNDevice,
                APPLICATION_TUN2SOCKS_DEVICE_NAME,
            ),
            '_startLinuxTun',
        )

    def _startLinuxTun(self):
        """Start Linux tun2socks after the host device exists."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.StartingTUNRuntime)

        try:
            self._startTUN()
        except RuntimeStartError as ex:
            self._fail(ex.message, ex.details)

            return

        self._observeRuntime(
            self._tun,
            CoreRuntimeStartup(),
            '_commit',
            ConnectionStartStage.WaitingTUNRuntime,
        )

    def _commit(self):
        """Transfer exact runtime ownership only after every stage succeeds."""
        if not self._isCurrent():
            return

        self._setStage(ConnectionStartStage.Committing)

        primaryRuntime = self.attempt.runtimes[0] if self.attempt.runtimes else None
        self.attempt.commit(self.exitCallback)
        if not self.proxyModeOnly:
            self.manager._wfpActiveConfiguration = self.attempt.runtimeConfiguration
            self.manager._wfpActiveRuntime = primaryRuntime
            self.manager._startWfpBroker(self.attempt.runtimeConfiguration)
        elif self.manager._wfpPolicyHasProxyRules:
            if self.manager._wfpBrokerEndpoint is not None:
                self.manager._publishWfpEndpointConfig()
            elif self.manager._wfpActiveConfiguration is not None:
                self.manager._startWfpBroker(self.manager._wfpActiveConfiguration)
        self._terminal = True

        self._setStage(ConnectionStartStage.Succeeded)
        self.succeeded.emit(self)

        self.manager._finishStartOperation(self)
        self.deleteLater()

    def _cancelObservers(self):
        """Cancel every child observer owned by this operation."""
        if self._readinessProbe is not None:
            self._readinessProbe.cancel()
            self._readinessProbe = None

        if self._conditionProbe is not None:
            self._conditionProbe.cancel()
            self._conditionProbe = None

        if self._dnsOperation is not None:
            self._dnsOperation.cancel()
            self._dnsOperation = None

        self._conditionContinuation = ''

    def _fail(self, message='', details=''):
        """Roll back and publish one terminal failure."""
        if self._terminal:
            return

        self._terminal = True
        self._cancelObservers()

        concise = str(message or '')

        if concise:
            self.manager._lastStartError = concise

        self.attempt.rollback(f'connection startup failed: {details or concise}')

        self._setStage(ConnectionStartStage.Failed)
        self.failed.emit(self, concise, str(details or ''))

        self.manager._finishStartOperation(self)
        self.deleteLater()

    def cancel(self):
        """Cancel this generation and roll back only its acquired resources."""
        if self._terminal:
            return False

        self._terminal = True
        self._cancelObservers()

        self.attempt.rollback('connection startup cancelled')

        self._setStage(ConnectionStartStage.Cancelled)
        self.cancelled.emit(self)

        self.manager._finishStartOperation(self)
        self.deleteLater()

        return True


class ConnectionManager(Mixins.CleanupOnExit):
    """Coordinate proxy cores, TUN setup, DNS changes, and routing cleanup."""

    def __init__(self, *args, **kwargs):
        """Initialize the connection manager."""
        self._dnsResolver = kwargs.pop('dnsResolver', None)

        super().__init__(*args, **kwargs)

        self.uniqueCleanup = False
        self._leases = list()
        self._lastStartError = ''
        self._startGeneration = 0
        self._activeStartOperation = None
        self._activeTUNBackend = None
        self._wfpRuntimeGeneration = 0
        self._wfpPolicyGeneration = 0
        self._wfpPolicyHasProxyRules = False
        self._wfpPolicyBackend = 0
        self._wfpActiveConfiguration = None
        self._wfpActiveRuntime = None
        self._wfpIpcController = None
        self._wfpBrokerPending = {}
        self._wfpUdpBrokerPending = {}
        self._wfpTcpBrokerEndpoint = None
        self._wfpUdpBrokerEndpoint = None
        self._wfpUdpExpected = False
        self._wfpEndpointPending = {}
        self._wfpPolicyPending = {}
        self._wfpPolicyReady = False
        self._wfpBrokerEndpoint = None
        self._wfpUdpExpected = False

    def _getWfpIpcController(self):
        """Create the background IPC worker only when Windows WFP is needed."""
        if sys.platform != 'win32':
            return None
        if self._wfpIpcController is None:
            controller = WfpIpcController(parent=self)
            controller.requestFinished.connect(self._onWfpIpcRequestFinished)
            self._wfpIpcController = controller
        return self._wfpIpcController

    def _onWfpIpcRequestFinished(self, requestId, command, result, error):
        """Handle asynchronous WFP completions without stale-request state corruption."""
        if error:
            logger.warning(f'WFP IPC {command} request failed: {error}')
            if command == 'set-endpoint':
                requestedGeneration = self._wfpEndpointPending.pop(requestId, None)
                if requestedGeneration != self.wfpRuntimeSnapshot.generation:
                    logger.debug('ignoring a stale WFP endpoint update failure')
                    return
                self._wfpEndpointPending.clear()
                self._wfpBrokerEndpoint = None
                self._wfpUdpExpected = False
                self._wfpTcpBrokerEndpoint = None
                self._wfpUdpBrokerEndpoint = None
                if self._wfpIpcController is not None:
                    self._wfpIpcController.clearEndpointConfig()
                    self._wfpIpcController.stopBroker()
            elif command in ('start-broker', 'start-udp-broker'):
                pendingMap = (
                    self._wfpBrokerPending if command == 'start-broker'
                    else self._wfpUdpBrokerPending
                )
                pending = pendingMap.pop(requestId, None)
                if (
                    pending is None
                    or pending[1] != self.wfpRuntimeSnapshot.generation
                    or pending[0] != self._wfpPolicyBackend
                ):
                    logger.debug(f'ignoring stale WFP {command} failure')
                    return
                self._wfpBrokerPending.clear()
                self._wfpUdpBrokerPending.clear()
                self._wfpEndpointPending.clear()
                self._wfpBrokerEndpoint = None
                self._wfpUdpExpected = False
                self._wfpTcpBrokerEndpoint = None
                self._wfpUdpBrokerEndpoint = None
                if self._wfpIpcController is not None:
                    self._wfpIpcController.clearEndpointConfig()
                    self._wfpIpcController.stopBroker()
            elif command in ('set-policy', 'clear-policy'):
                requestedPolicyGeneration = self._wfpPolicyPending.pop(requestId, None)
                if requestedPolicyGeneration != self._wfpPolicyGeneration:
                    logger.debug('ignoring a stale WFP policy request failure')
                    return
                self._wfpPolicyPending.clear()
                self._wfpPolicyReady = False
                self._wfpBrokerPending.clear()
                self._wfpUdpBrokerPending.clear()
                self._wfpEndpointPending.clear()
                self._wfpBrokerEndpoint = None
                self._wfpUdpExpected = False
                self._wfpTcpBrokerEndpoint = None
                self._wfpUdpBrokerEndpoint = None
                self._wfpPolicyHasProxyRules = False
                self._wfpPolicyBackend = 0
                if self._wfpIpcController is not None:
                    self._wfpIpcController.clearEndpointConfig()
                    self._wfpIpcController.stopBroker()
        elif command == 'status':
            logger.debug('WFP service status request completed')
        elif command == 'start-broker' and result is not None:
            pending = self._wfpBrokerPending.pop(requestId, None)
            if pending is None:
                logger.debug('ignoring a stale WFP TCP broker start response')
                return
            backend, requestedGeneration = pending[:2]
            if (
                not self._wfpPolicyReady
                or not self._wfpPolicyHasProxyRules
                or backend != self._wfpPolicyBackend
                or requestedGeneration != self.wfpRuntimeSnapshot.generation
            ):
                logger.debug('ignoring a WFP TCP broker response for an inactive policy/runtime')
                return
            self._wfpTcpBrokerEndpoint = (
                backend, result.broker_process_id,
                result.tcp_port_v4, result.tcp_port_v6,
            )
            logger.info(
                f'WFP TCP broker started: pid={result.broker_process_id}, '
                f'IPv4={result.tcp_port_v4}, IPv6={result.tcp_port_v6}'
            )
            if self._wfpUdpExpected:
                try:
                    controller = self._wfpIpcController
                    udpRequestId = controller.startUdpBroker(
                        pending[2], pending[3],
                        bool(result.tcp_port_v4), bool(result.tcp_port_v6),
                    ) if controller is not None else None
                except Exception as startError:
                    logger.warning(f'WFP UDP broker start could not be queued: {startError}')
                    udpRequestId = None
                if udpRequestId is None:
                    self._wfpBrokerEndpoint = None
                    self._wfpTcpBrokerEndpoint = None
                    self._wfpUdpExpected = False
                    if self._wfpIpcController is not None:
                        self._wfpIpcController.clearEndpointConfig()
                        self._wfpIpcController.stopBroker()
                    return
                self._wfpUdpBrokerPending[udpRequestId] = pending
            self._completeWfpBrokerStartup()
        elif command == 'start-udp-broker' and result is not None:
            pending = self._wfpUdpBrokerPending.pop(requestId, None)
            if pending is None:
                logger.debug('ignoring a stale WFP UDP broker start response')
                return
            backend, requestedGeneration = pending[:2]
            if (
                not self._wfpPolicyReady
                or not self._wfpPolicyHasProxyRules
                or backend != self._wfpPolicyBackend
                or requestedGeneration != self.wfpRuntimeSnapshot.generation
            ):
                logger.debug('ignoring a WFP UDP broker response for an inactive policy/runtime')
                return
            self._wfpUdpBrokerEndpoint = (
                backend, result.broker_process_id,
                result.udp_port_v4, result.udp_port_v6,
            )
            logger.info(
                f'WFP UDP broker started: pid={result.broker_process_id}, '
                f'IPv4={result.udp_port_v4}, IPv6={result.udp_port_v6}'
            )
            self._completeWfpBrokerStartup()
        elif command in ('start-broker', 'start-udp-broker'):
            pendingMap = (
                self._wfpBrokerPending if command == 'start-broker'
                else self._wfpUdpBrokerPending
            )
            pending = pendingMap.pop(requestId, None)
            if (
                pending is None
                or pending[1] != self.wfpRuntimeSnapshot.generation
                or pending[0] != self._wfpPolicyBackend
            ):
                logger.debug(f'ignoring stale WFP {command} completion without result')
                return
            self._wfpBrokerPending.clear()
            self._wfpUdpBrokerPending.clear()
            self._wfpBrokerEndpoint = None
            self._wfpUdpExpected = False
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            if self._wfpIpcController is not None:
                self._wfpIpcController.clearEndpointConfig()
                self._wfpIpcController.stopBroker()
        elif command == 'set-endpoint':
            requestedGeneration = self._wfpEndpointPending.pop(requestId, None)
            if requestedGeneration != self.wfpRuntimeSnapshot.generation:
                logger.debug('ignoring a stale WFP endpoint update completion')
                return
            logger.info('WFP TCP/UDP redirect endpoint configuration updated')
        elif command == 'set-policy':
            requestedPolicyGeneration = self._wfpPolicyPending.pop(requestId, None)
            if requestedPolicyGeneration != self._wfpPolicyGeneration:
                logger.debug('ignoring a stale WFP application policy completion')
                return
            self._wfpPolicyReady = True
            logger.info('WFP application routing policy updated')
            if self._wfpPolicyHasProxyRules and self._wfpActiveConfiguration is not None:
                self._startWfpBroker(
                    self._wfpActiveConfiguration, resetExisting=False
                )
        elif command == 'clear-policy':
            requestedPolicyGeneration = self._wfpPolicyPending.pop(requestId, None)
            if requestedPolicyGeneration != self._wfpPolicyGeneration:
                logger.debug('ignoring a stale WFP policy clear completion')
                return
            logger.info('WFP application routing policy cleared')
        elif command == 'stop-broker':
            # Do not clear pending start state here. A new start may already
            # be queued behind this stop request on the single IPC worker.
            logger.debug('WFP TCP/UDP broker stop request completed')
        elif command == 'stop-udp-broker':
            # Likewise, the completion may arrive after a replacement UDP
            # broker start has already been queued.
            logger.debug('WFP UDP broker stop request completed')

    def _nextWfpPolicyGeneration(self):
        """Return a process-restart-safe generation for WFP policy updates."""
        self._wfpPolicyGeneration = max(
            self._wfpPolicyGeneration + 1,
            time.monotonic_ns(),
        )
        return self._wfpPolicyGeneration

    def setWfpApplicationPolicy(self, rules, backend):
        """Install application-specific WFP Direct/Proxy rules asynchronously."""
        if sys.platform != 'win32':
            return None

        items = [dict(rule) for rule in rules]
        generation = self._nextWfpPolicyGeneration()
        pack_application_routing_policy(items, backend, generation)
        hasProxyRules = any(
            bool(item.get('enabled', True))
            and (
                str(item.get('action', 'direct')).casefold() == 'proxy'
                or item.get('action') == 1
            )
            for item in items
        )

        controller = self._getWfpIpcController()
        # Disable the old endpoint before replacing the policy filters. This
        # prevents a new Proxy policy from briefly using an old backend.
        self._wfpBrokerEndpoint = None
        self._wfpTcpBrokerEndpoint = None
        self._wfpUdpBrokerEndpoint = None
        self._wfpUdpBrokerPending.clear()
        self._wfpBrokerPending.clear()
        self._wfpEndpointPending.clear()
        self._wfpPolicyPending.clear()
        self._wfpPolicyReady = False
        self._wfpUdpExpected = False
        controller.clearEndpointConfig()
        controller.stopBroker()

        requestId = controller.setPolicy(items, backend, generation)
        if requestId is None:
            return None

        self._wfpPolicyHasProxyRules = hasProxyRules
        self._wfpPolicyBackend = int(backend) if hasProxyRules else 0
        self._wfpPolicyPending[requestId] = generation

        # Broker activation waits for the native filter transaction to commit.
        # Starting it earlier can publish a live endpoint for a policy that
        # later fails to install, or race a newer policy replacement.
        return requestId

    def clearWfpApplicationPolicy(self):
        """Remove application-specific WFP filters asynchronously."""
        if sys.platform != 'win32':
            return None

        controller = self._getWfpIpcController()
        self._nextWfpPolicyGeneration()
        self._wfpPolicyHasProxyRules = False
        self._wfpPolicyBackend = 0
        self._wfpPolicyReady = False
        self._wfpPolicyPending.clear()
        self._wfpUdpExpected = False
        self._wfpBrokerEndpoint = None
        self._wfpTcpBrokerEndpoint = None
        self._wfpUdpBrokerEndpoint = None
        self._wfpUdpBrokerPending.clear()
        self._wfpBrokerPending.clear()
        self._wfpEndpointPending.clear()
        controller.clearEndpointConfig()
        controller.stopBroker()
        return controller.clearPolicy()

    def _startWfpBroker(self, configuration, resetExisting=True):
        """Start the supported TCP/UDP brokers for the active SOCKS upstream."""
        if sys.platform != 'win32':
            return None
        if SystemRuntime.isTUNMode():
            try:
                self.clearWfpApplicationPolicy()
            except Exception:
                logger.exception('failed to disable WFP application routing in TUN mode')
            return None
        if not self._wfpPolicyHasProxyRules or not self._wfpPolicyReady:
            return None

        try:
            controller = self._getWfpIpcController()
            if resetExisting:
                # Invalidate any endpoint left by a previous core before inspecting
                # the new upstream. Unsupported or malformed backends must not reuse it.
                controller.clearEndpointConfig()
                controller.stopBroker()
            self._wfpBrokerEndpoint = None
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            self._wfpUdpBrokerPending.clear()
            self._wfpBrokerPending.clear()
            self._wfpEndpointPending.clear()
            self._wfpUdpExpected = False

            runtimeConfiguration = (
                configuration.connection
                if isinstance(configuration, ServerProfile)
                else configuration
            )
            factory = getPluginRegistry().factoryForConfig(runtimeConfiguration)
            factoryId = str(getattr(factory, 'factoryId', '')).casefold()
            backend = {
                'official.xray': 1,
                'official.hysteria2': 2,
            }.get(factoryId)
            if backend is None or backend != self._wfpPolicyBackend:
                logger.debug(
                    f'WFP TCP broker skipped for unsupported or mismatched backend: '
                    f'{factoryId or "unknown"}'
                )
                return None

            udpSupported = UDP_WFP_REDIRECT_EXPERIMENTAL_ENABLED
            if factoryId == 'official.hysteria2':
                socksConfig = runtimeConfiguration.get('socks5', {})
                if not isinstance(socksConfig, dict):
                    socksConfig = {}
                if (
                    socksConfig.get('username')
                    or socksConfig.get('password')
                    or socksConfig.get('auth')
                ):
                    logger.warning(
                        'WFP TCP broker requires a no-auth Hysteria2 SOCKS5 inbound'
                    )
                    return None
                endpoint = str(socksConfig.get('listen', '') or '').strip()
                udpSupported = udpSupported and not bool(socksConfig.get('disable_udp', False))
            else:
                endpointGetter = getattr(runtimeConfiguration, 'socksProxy', None)
                if not callable(endpointGetter):
                    logger.debug('active core does not expose a SOCKS inbound endpoint')
                    return None
                endpoint = str(endpointGetter() or '').strip()

                # The native broker currently implements SOCKS5 no-auth only.
                inbounds = runtimeConfiguration.get('inbounds', [])
                for inbound in inbounds if isinstance(inbounds, list) else ():
                    if not isinstance(inbound, dict):
                        continue
                    if str(inbound.get('protocol', '')).casefold() != 'socks':
                        continue
                    settings = inbound.get('settings', {})
                    if isinstance(settings, dict) and (
                        str(settings.get('auth', 'noauth')).casefold() != 'noauth'
                        or settings.get('accounts')
                    ):
                        logger.warning(
                            'WFP TCP broker requires a no-auth Xray SOCKS5 inbound'
                        )
                        return None
                    udpSupported = udpSupported and isinstance(settings, dict) and bool(settings.get('udp', False))
                    break

            if not endpoint:
                logger.warning('WFP TCP broker skipped: no local SOCKS inbound is configured')
                return None

            host, port = parseHostPort(endpoint)
            socksPort = int(port)
            controller.queryStatus()
            self._wfpUdpExpected = udpSupported
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            requestId = controller.startBroker(host, socksPort)
            if requestId is not None:
                # Start UDP only after TCP telemetry reveals which listener
                # families actually came up on this machine.
                pending = (backend, self.wfpRuntimeSnapshot.generation, host, socksPort)
                self._wfpBrokerPending[requestId] = pending
            return requestId
        except Exception as error:
            logger.warning(f'WFP TCP/UDP broker start could not be queued: {error}')
            if self._wfpIpcController is not None:
                self._wfpIpcController.clearEndpointConfig()
                self._wfpIpcController.stopBroker()
            self._wfpBrokerEndpoint = None
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            self._wfpUdpExpected = False
            self._wfpUdpBrokerPending.clear()
            self._wfpBrokerPending.clear()
            return None

    def _completeWfpBrokerStartup(self):
        """Publish only after every required transport broker is ready."""
        tcp = self._wfpTcpBrokerEndpoint
        udp = self._wfpUdpBrokerEndpoint
        if tcp is None or (self._wfpUdpExpected and udp is None):
            return None
        backend, brokerPid, tcpPortV4, tcpPortV6 = tcp
        udpPortV4 = udp[2] if udp is not None else 0
        udpPortV6 = udp[3] if udp is not None else 0
        if udp is not None and (udp[0] != backend or udp[1] != brokerPid):
            logger.error('WFP TCP and UDP brokers returned inconsistent process/backend identity')
            if self._wfpIpcController is not None:
                self._wfpIpcController.clearEndpointConfig()
                self._wfpIpcController.stopBroker()
            self._wfpBrokerEndpoint = None
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            return None
        self._wfpBrokerEndpoint = (
            backend, brokerPid, tcpPortV4, tcpPortV6, udpPortV4, udpPortV6
        )
        return self._publishWfpEndpointConfig()

    def _publishWfpEndpointConfig(self):
        """Publish broker telemetry and the current live-core PID snapshot atomically."""
        if self._wfpIpcController is None or self._wfpBrokerEndpoint is None:
            return None

        backend, brokerPid, tcpPortV4, tcpPortV6, udpPortV4, udpPortV6 = self._wfpBrokerEndpoint
        try:
            snapshot = self.wfpRuntimeSnapshot
            payload = build_endpoint_config(
                snapshot,
                backend,
                brokerPid,
                tcpPortV4,
                tcpPortV6,
                udp_port_v4=udpPortV4,
                udp_port_v6=udpPortV6,
            )
        except (TypeError, ValueError) as error:
            logger.error(f'WFP endpoint configuration rejected locally: {error}')
            self._wfpEndpointPending.clear()
            self._wfpIpcController.clearEndpointConfig()
            self._wfpIpcController.stopBroker()
            self._wfpBrokerEndpoint = None
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            return None

        requestId = self._wfpIpcController.setEndpointConfig(payload)
        if requestId is not None:
            self._wfpEndpointPending[requestId] = snapshot.generation
        return requestId

    def _advanceWfpRuntimeGeneration(self):
        """Advance the identity of the committed runtime ownership snapshot."""
        self._wfpRuntimeGeneration = (
            self._wfpRuntimeGeneration + 1
        ) & 0xFFFFFFFFFFFFFFFF

        if self._wfpRuntimeGeneration == 0:
            self._wfpRuntimeGeneration = 1

    @property
    def wfpRuntimeSnapshot(self):
        """Return a validated immutable snapshot for future WFP endpoint updates."""
        return WfpRuntimeSnapshot(
            self._wfpRuntimeGeneration or 1,
            self.wfpExcludedProcessIds,
        )

    @property
    def runtimes(self):
        """Return committed runtimes without exposing the mutable owner list."""
        return [lease.runtime for lease in self._leases]

    @property
    def activeTUNBackend(self):
        """Return the backend selected for the current connection lifecycle."""
        return self._activeTUNBackend

    @property
    def wfpExcludedProcessIds(self):
        """Return live proxy-core PIDs that must bypass WFP redirection.

        The TUN packet-path runtime is deliberately excluded: it is not the
        socket-owning proxy core and must not be conflated with Xray or
        Hysteria2. PID values are sampled on demand so stopped/restarted
        runtimes cannot leave a cached stale process identifier here.
        """
        return collect_live_proxy_process_ids(
            self.runtimes,
            is_excluded_runtime=lambda runtime: isinstance(runtime, Tun2socks),
        )

    def _connectionDnsResolver(self) -> DnsResolver:
        """Return the resolver owned by this connection-manager lifecycle."""
        if self._dnsResolver is None:
            # Creating QNetworkAccessManager during module import is invalid:
            # QApplication does not exist yet.  DNS is needed only for the
            # application-managed TUN path, so acquire it at that boundary.
            self._dnsResolver = DnsResolver()

        return self._dnsResolver

    @property
    def lastStartError(self) -> str:
        """Return the concise failure reported by the latest runtime start."""
        return self._lastStartError

    def _startCoreRuntime(
        self,
        config,
        routing,
        exitCallback=None,
        msgCallback=None,
        proxyModeOnly=False,
        log=True,
        **kwargs,
    ) -> Tuple[Union[CoreRuntime, None], bool]:
        """Construct and start the core runtime selected for a configuration."""
        return getPluginRegistry().startCoreRuntime(
            config,
            routing,
            exitCallback=exitCallback,
            messageCallback=msgCallback,
            proxyModeOnly=proxyModeOnly,
            log=log,
            **kwargs,
        )

    @staticmethod
    def _runtimeConfiguration(config, deepcopy: bool):
        """Return the attempt-scoped configuration used for runtime preparation."""
        return config.deepcopy() if deepcopy else config

    def _prepareTUNPolicy(self, config, proxyModeOnly: bool) -> tuple[bool, bool]:
        """Prepare plugin-native TUN and decide whether tun2socks is required."""
        tunModeRequested = not proxyModeOnly and SystemRuntime.isTUNMode()

        self._activeTUNBackend = None

        if not tunModeRequested:
            return False, False

        registry = getPluginRegistry()

        try:
            tunBackend = AppSettings.get('TUNBackend')
        except AttributeError:
            # Keep isolated/service-only callers compatible before controller
            # settings have been registered by application composition.
            tunBackend = 'auto'

        tunBackend = str(tunBackend or 'auto').strip().casefold()

        # Auto mode follows the active core instead of legacy per-core TUN
        # switches: Xray and Hysteria 2 always use their matching native TUN.
        factory = registry.factoryForConfig(config)
        factoryId = str(getattr(factory, 'factoryId', '')).casefold()
        automaticBackend = {
            'official.xray': 'xray',
            'official.hysteria2': 'hysteria2',
        }.get(factoryId)

        nativeUnavailable = None
        if tunBackend == 'auto':
            try:
                if automaticBackend:
                    pluginTUN = registry.prepareTUN(config, automaticBackend)
                else:
                    pluginTUN = registry.prepareTUN(config)
            except TUNUnavailableError as error:
                nativeUnavailable = error
                pluginTUN = False
        else:
            pluginTUN = registry.prepareTUN(config, tunBackend)

        if pluginTUN:
            factory = registry.factoryForConfig(config)
            factoryId = getattr(factory, 'factoryId', 'unknown')
            self._activeTUNBackend = {
                'official.xray': 'xray',
                'official.hysteria2': 'hysteria2',
            }.get(factoryId, 'native')
            logger.info(
                f'native TUN backend selected: {factoryId}; '
                f'preference: {tunBackend}'
            )

            return True, False

        useAppTun2socks = registry.usesApplicationTun2socks(config)

        if nativeUnavailable is not None:
            # Tun2socks needs a configured SOCKS listener from the same core.
            # Do not substitute an empty endpoint or override a custom TUN.
            try:
                host, port = parseHostPort(config.socksProxy())
                hasSocks = bool(host and port and int(port) > 0)
            except (AttributeError, TypeError, ValueError):
                hasSocks = False

            if not useAppTun2socks or not hasSocks:
                if useAppTun2socks and not hasSocks:
                    logger.warning('Auto TUN fallback requires a valid SOCKS endpoint')
                raise nativeUnavailable

            logger.info('Native TUN unavailable during preparation; trying Tun2socks')

        if not useAppTun2socks and tunBackend == 'auto':
            raise TUNPreparationError(
                'No compatible TUN backend is available for the selected core. '
                'Native TUN and application Tun2socks are both unavailable.'
            )

        if useAppTun2socks:
            self._activeTUNBackend = 'tun2socks'
            logger.info(
                f'application-managed Tun2socks selected; preference: {tunBackend}. '
                f'Remote address: {config.remoteAddress()!r}'
            )
        else:
            logger.info(
                'application-managed tun2socks skipped by the active '
                'core runtime configuration'
            )

        return False, useAppTun2socks

    def _startPrimaryRuntime(
        self,
        attempt: _ConnectionStartAttempt,
        routing,
        exitCallback,
        msgCallbackCore,
        proxyModeOnly,
        log,
        **kwargs,
    ) -> bool:
        """Start and track the plugin-selected primary runtime."""
        runtime, success = self._startCoreRuntime(
            attempt.runtimeConfiguration,
            routing,
            exitCallback,
            msgCallbackCore,
            proxyModeOnly,
            log,
            **kwargs,
        )

        attempt.ownRuntime(runtime)

        if success:
            return True

        self._lastStartError = 'Failed to start core'

        if isinstance(runtime, CoreRuntime):
            logger.error(f'core {runtime.name()} start failed')

        return False

    @staticmethod
    def waitForTUNDeviceBroughtUp(func: Callable[[str], bool], deviceName: str) -> bool:
        """Wait for the platform to expose the configured TUN device."""
        for counter in range(0, 10000, 100):
            if func(deviceName):
                logger.info(
                    f'find TUN device \'{deviceName}\' success. Counter: {counter}'
                )

                return True

            PySide6Legacy.eventLoopWait(100)

        logger.error(f'find TUN device \'{deviceName}\' failed')

        return False

    def start(
        self,
        config: CoreConfiguration | ServerProfile,
        routing: str,
        exitCallback=None,
        msgCallbackCore=None,
        msgCallbackTUN_=None,
        deepcopy=True,
        proxyModeOnly=False,
        log=True,
        **kwargs,
    ) -> bool:
        """Run the legacy synchronous startup compatibility path.

        Normal GUI connections use :meth:`startAsync`. This path remains for
        third-party plugins and non-interactive callers that rely on historical
        synchronous launch semantics.
        """
        self._lastStartError = ''

        attempt = _ConnectionStartAttempt(
            self, self._runtimeConfiguration(config, deepcopy)
        )

        try:
            return self._startAttempt(
                attempt,
                routing,
                exitCallback=exitCallback,
                msgCallbackCore=msgCallbackCore,
                msgCallbackTUN_=msgCallbackTUN_,
                proxyModeOnly=proxyModeOnly,
                log=log,
                **kwargs,
            )
        except Exception:
            # Any non-exit exceptions

            attempt.rollback('unexpected error during connection startup')

            raise

    def startAsync(
        self,
        config: CoreConfiguration | ServerProfile,
        routing: str,
        exitCallback=None,
        msgCallbackCore=None,
        msgCallbackTUN_=None,
        deepcopy=True,
        proxyModeOnly=False,
        log=True,
        **kwargs,
    ):
        """Create and schedule one manager-owned startup transaction."""
        if self._activeStartOperation is not None:
            self._activeStartOperation.cancel()

        self._lastStartError = ''
        self._startGeneration += 1

        operation = ConnectionStartOperation(
            self,
            self._startGeneration,
            config,
            routing,
            exitCallback=exitCallback,
            msgCallbackCore=msgCallbackCore,
            msgCallbackTUN_=msgCallbackTUN_,
            deepcopy=deepcopy,
            proxyModeOnly=proxyModeOnly,
            log=log,
            options=kwargs,
        )

        self._activeStartOperation = operation

        singleShotWeakly(0, operation, 'start')

        return operation

    def _finishStartOperation(self, operation):
        """Release manager ownership of one exact terminal generation."""
        if self._activeStartOperation is operation:
            self._activeStartOperation = None

    def cancelStart(self, operation=None):
        """Cancel the current startup generation when it matches *operation*."""
        current = self._activeStartOperation

        if current is None or (operation is not None and current is not operation):
            return False

        return current.cancel()

    def _startAttempt(
        self,
        attempt: _ConnectionStartAttempt,
        routing: str,
        exitCallback=None,
        msgCallbackCore=None,
        msgCallbackTUN_=None,
        proxyModeOnly=False,
        log=True,
        **kwargs,
    ) -> bool:
        """Execute the semantic stages for one prepared connection attempt."""
        configcopy = attempt.runtimeConfiguration

        def abortStart(message: str = ''):
            """Roll back only resources acquired by this startup attempt."""
            return attempt.rollback(message)

        try:
            (
                attempt.nativeTUNHandled,
                attempt.applicationTun2socks,
            ) = self._prepareTUNPolicy(configcopy, proxyModeOnly)
        except TUNPreparationError as ex:
            self._lastStartError = str(ex)

            return abortStart(f'native TUN preparation failed: {self._lastStartError}')

        tunModeRequested = not proxyModeOnly and SystemRuntime.isTUNMode()

        if not self._startPrimaryRuntime(
            attempt,
            routing,
            exitCallback,
            msgCallbackCore,
            proxyModeOnly,
            log,
            **kwargs,
        ):
            return abortStart()

        if tunModeRequested and attempt.applicationTun2socks:
            if not self._startApplicationTun2socks(
                attempt, exitCallback, msgCallbackTUN_
            ):
                return False

        primaryRuntime = attempt.runtimes[0] if attempt.runtimes else None
        attempt.commit()
        if not proxyModeOnly:
            self._wfpActiveConfiguration = attempt.runtimeConfiguration
            self._wfpActiveRuntime = primaryRuntime
            self._startWfpBroker(attempt.runtimeConfiguration)
        elif self._wfpPolicyHasProxyRules:
            if self._wfpBrokerEndpoint is not None:
                self._publishWfpEndpointConfig()
            elif self._wfpActiveConfiguration is not None:
                self._startWfpBroker(self._wfpActiveConfiguration)

        return True

    @staticmethod
    def _configureWindowsTunAdapterDNS() -> bool:
        """Assign the tunnel's DNS before changing the physical adapter or routes."""
        interfaceDNS = (
            userTunAdapterInterfaceDNS() or APPLICATION_TUN2SOCKS_INTERFACE_DNS_ADDRESS
        )
        # The new virtual adapter cannot validate reachability until the gateway
        # and routes are installed; still require Windows to accept each setting.
        return SystemRoutingTable.WIN32SetInterfaceDNS(
            APPLICATION_TUN2SOCKS_DEVICE_NAME, interfaceDNS, False, validate=False
        )

    def _startApplicationTun2socks(
        self,
        attempt: _ConnectionStartAttempt,
        exitCallback,
        msgCallbackTUN_,
    ) -> bool:
        """Acquire the application-managed tun2socks and host-network stage."""
        configcopy = attempt.runtimeConfiguration

        def abortStart(message: str = ""):
            return attempt.rollback(message)

        if PLATFORM == 'Windows':
            # cleanup first
            SystemRoutingTable.delete('0.0.0.0', APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS)

        # Handle user defined settings
        userGateway, userInterfaceIP = (
            userDefaultPrimaryGatewayIP(),
            userPrimaryAdapterInterfaceIP(),
        )

        if userGateway and userInterfaceIP:
            logger.info(
                f'got user defined TUN settings. '
                f'\'DefaultPrimaryGatewayIP\': {userGateway}. '
                f'\'PrimaryAdapterInterfaceIP\': {userInterfaceIP}'
            )

            gateway, interface = userGateway, userInterfaceIP
        else:
            logger.info(
                f'automatically fetching TUN settings: '
                f'\'DefaultPrimaryGatewayIP\' and \'PrimaryAdapterInterfaceIP\''
            )

            defaultGateway = SystemRoutingTable.getDefaultGateway()

            if PLATFORM == 'Darwin':
                # Need this?
                defaultGateway = list(
                    # Filter TUN Gateway
                    filter(
                        lambda x: x != APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
                        defaultGateway,
                    )
                )

            if len(defaultGateway) != 1:
                return abortStart(f'bad default gateway: {defaultGateway}')

            if PLATFORM == 'Windows' or PLATFORM == 'Linux':
                # On Linux the 'interface' is a name
                gateway, interface = defaultGateway[0]
            elif PLATFORM == 'Darwin':
                gateway, interface = defaultGateway[0], None
            else:
                return abortStart(f'unrecognized platform: {PLATFORM}')

        tcpSendBufferSize, tcpReceiveBufferSize, tcpAutoTuning = (
            userTcpSendBufferSize(),
            userTcpReceiveBufferSize(),
            userTcpAutoTuning(),
        )

        if tcpSendBufferSize != 1:
            logger.info(
                f'got user defined TUN settings. TcpSendBufferSize: {tcpSendBufferSize}'
            )

        if tcpReceiveBufferSize != 1:
            logger.info(
                f'got user defined TUN settings. TCPReceiveBufferSize: {tcpReceiveBufferSize}'
            )

        if tcpAutoTuning == 'False':
            tcpAutoTuning = False
        elif tcpAutoTuning == 'True':
            tcpAutoTuning = True

            logger.info(
                f'got user defined TUN settings. TcpAutoTuning: {tcpAutoTuning}'
            )
        else:
            tcpAutoTuning = False

        if PLATFORM != 'Linux':
            interfaceArg = APPLICATION_TUN2SOCKS_NETWORK_INTERFACE_NAME
        else:
            interfaceArg = interface

        tun = Tun2socks(
            APPLICATION_TUN2SOCKS_DEVICE_NAME,
            interfaceArg,
            'error',
            f'socks5://{configcopy.socksProxy()}',
            '',
            f'{tcpSendBufferSize}MB',
            f'{tcpReceiveBufferSize}MB',
            tcpAutoTuning,
            exitCallback=exitCallback,
            msgCallback=msgCallbackTUN_,
        )

        attempt.ownRuntime(tun)

        startTUN = tun.start

        if PLATFORM != 'Linux':
            # Windows & macOS: bring up TUN first
            try:
                startTUN()
            except RuntimeStartError:
                return abortStart(f'core {Tun2socks.name()} start failed')

        # Handle user defined settings
        bypassTUN = userBypassTUNAdapterInterfaceIP()

        if bypassTUN:
            try:
                bypassSplit = bypassTUN.split(',')
            except Exception as ex:
                # Any non-exit exceptions

                logger.error(f'error when processing user TUN bypass settings: {ex}')

                SystemRoutingTable.managedRoutes.clear()

                return abortStart()
            else:
                for bypass in bypassSplit:
                    bypass = bypass.strip()

                    if isValidIPAddress(bypass):
                        logger.info(f'processing user TUN bypass IP: {bypass}')

                        SystemRoutingTable.managedRoutes.append([bypass, gateway])
                    else:
                        logger.error(
                            f'invalid IP address when processing '
                            f'user TUN bypass settings: {bypass}'
                        )

                        SystemRoutingTable.managedRoutes.clear()

                        return abortStart()
        else:
            logger.info(
                f'automatically fetching TUN settings: '
                f'\'BypassTUNAdapterInterfaceIP\''
            )

            address = configcopy.remoteAddress()

            if not isValidIPAddress(address):
                dnsResolver = self._connectionDnsResolver()
                dnsResolver.configureHttpProxy(configcopy.httpProxy())

                error, resolved = dnsResolver.resolve(address)

                if error:
                    SystemRoutingTable.managedRoutes.clear()

                    return abortStart(f'DNS resolution failed: {address}')
                else:
                    for address in resolved:
                        SystemRoutingTable.managedRoutes.append([address, gateway])
            else:
                SystemRoutingTable.managedRoutes.append([address, gateway])

        # Platform specific implementation
        if PLATFORM == 'Windows':
            if not self.waitForTUNDeviceBroughtUp(
                SystemRoutingTable.WIN32IpconfigFindContent,
                APPLICATION_TUN2SOCKS_DEVICE_NAME,
            ):
                return abortStart()

            if not self._configureWindowsTunAdapterDNS():
                self._lastStartError = WINDOWS_TUN_DNS_ERROR

                return abortStart(WINDOWS_TUN_DNS_ERROR)

            # Handle user defined settings
            userInterfaceName = userPrimaryAdapterInterfaceName()

            if userInterfaceName:
                logger.info(
                    f'got user defined TUN settings. '
                    f'\'PrimaryAdapterInterfaceName\': {userInterfaceName}'
                )

                alias = userInterfaceName
            else:
                logger.info(
                    f'automatically fetching TUN settings: '
                    f'\'PrimaryAdapterInterfaceName\''
                )

                alias = SystemRoutingTable.WIN32GetInterfaceAliasByIP(interface)

            if alias:

                def _windowsCleanup(_alias):
                    """Handle windows cleanup for the core manager."""
                    SystemRoutingTable.WIN32SetInterfaceDNS(_alias)
                    SystemRoutingTable.WIN32FlushDNSCache()

                tun.cleanup = functools.partial(_windowsCleanup, alias)

                # Handle user defined settings
                userDisableInterfaceDNS = userDisablePrimaryAdapterInterfaceDNS()

                logger.info(f'DisablePrimaryInterfaceDNS: {userDisableInterfaceDNS}')

                if userDisableInterfaceDNS != 'False':
                    SystemRoutingTable.WIN32SetInterfaceDNS(alias, '127.0.0.1', False)

            SystemRoutingTable.addRelations()
            SystemRoutingTable.setDeviceGateway(
                APPLICATION_TUN2SOCKS_DEVICE_NAME,
                APPLICATION_TUN2SOCKS_IP_ADDRESS,
                APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
            )
            SystemRoutingTable.WIN32FlushDNSCache()

        # Platform specific implementation
        if PLATFORM == 'Darwin':
            for address in [
                *list(f'{2 ** (8 - x)}.0.0.0/{x}' for x in range(8, 0, -1)),
                '198.18.0.0/15',
            ]:
                SystemRoutingTable.managedRoutes.append(
                    [address, APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS]
                )

            servers = SystemRoutingTable.DarwinGetDNSServers()

            def _darwinCleanup(_servers):
                """Handle darwin cleanup for the core manager."""
                for _service, _dnsserver in _servers:
                    SystemRoutingTable.DarwinSetDNSServers(_service, _dnsserver)

            tun.cleanup = functools.partial(_darwinCleanup, servers)

            # Handle user defined settings
            userTunInterfaceDNS = userTunAdapterInterfaceDNS()

            if userTunInterfaceDNS == '':
                userTunInterfaceDNS = APPLICATION_TUN2SOCKS_INTERFACE_DNS_ADDRESS
            else:
                logger.info(
                    f'got user defined TUN settings. '
                    f'TunAdapterInterfaceDNS: {userTunInterfaceDNS}'
                )

            for service, dnsserver in servers:
                SystemRoutingTable.DarwinSetDNSServers(
                    service,
                    userTunInterfaceDNS,
                )

            SystemRoutingTable.setDeviceGateway(
                APPLICATION_TUN2SOCKS_DEVICE_NAME,
                APPLICATION_TUN2SOCKS_IP_ADDRESS,
                APPLICATION_TUN2SOCKS_GATEWAY_ADDRESS,
            )
            SystemRoutingTable.addRelations()

        # Platform specific implementation
        if PLATFORM == 'Linux':

            def _linuxCleanup():
                """Handle linux cleanup for the core manager."""
                SystemRoutingTable.LinuxDeleteTUNDevice(
                    APPLICATION_TUN2SOCKS_DEVICE_NAME
                )

            tun.cleanup = functools.partial(_linuxCleanup)

            if SystemRoutingTable.LinuxFindTUNDevice(APPLICATION_TUN2SOCKS_DEVICE_NAME):
                logger.info(
                    f'find TUN device {APPLICATION_TUN2SOCKS_DEVICE_NAME} success. '
                    f'Will not try to bring up TUN device again'
                )

                commandBringUpTUN = ''
            else:
                logger.info(
                    f'find TUN device {APPLICATION_TUN2SOCKS_DEVICE_NAME} failed. '
                    f'Will try to bring up TUN device'
                )

                commandBringUpTUN = (
                    f'ip tuntap add mode tun dev {APPLICATION_TUN2SOCKS_DEVICE_NAME}\n'
                    f'ip addr add 10.10.10.10/24 dev {APPLICATION_TUN2SOCKS_DEVICE_NAME}\n'
                    f'ip link set dev {APPLICATION_TUN2SOCKS_DEVICE_NAME} up'
                )

            commandAddDefaultRoute = (
                f'ip route add default dev {APPLICATION_TUN2SOCKS_DEVICE_NAME} '
                'metric 5'
            )

            def route(source, destination) -> str:
                """Configure platform routing for the active proxy connection."""
                return f'{source} via {destination} dev {interface}'

            iproute = SystemRoutingTable.LinuxGetIpRoute()

            commandBypass = '\n'.join(
                list(
                    f'ip route add {route(sourceIP, destinationIP)}'
                    for sourceIP, destinationIP in SystemRoutingTable.managedRoutes
                    if iproute.find(route(sourceIP, destinationIP)) == -1
                )
            )

            if SystemRuntime.flatpakID():
                tempdir = os.environ.get('TMPDIR')
            else:
                tempdir = None

            with tempfile.NamedTemporaryFile(
                mode='w', encoding='utf-8', suffix='.sh', dir=tempdir, delete=True
            ) as file:
                content = '\n'.join(
                    filter(
                        lambda x: x != '',
                        [commandBringUpTUN, commandAddDefaultRoute, commandBypass],
                    )
                )

                file.write(content)
                file.flush()

                if not SystemRoutingTable.LinuxExecutePrivilegedScript(
                    file.name, shell='bash'
                ):
                    return abortStart()

                if not self.waitForTUNDeviceBroughtUp(
                    SystemRoutingTable.LinuxFindTUNDevice,
                    APPLICATION_TUN2SOCKS_DEVICE_NAME,
                ):
                    return abortStart()

            # Now bring up TUN
            try:
                startTUN()
            except RuntimeStartError:
                return abortStart(f'core {Tun2socks.name()} start failed')

        return True

    def allRunning(self) -> bool:
        """Return whether every managed core runtime is running."""
        return all(runtime.isRunning() for runtime in self.runtimes)

    def anyRunning(self) -> bool:
        """Return whether any managed core runtime is running."""
        return any(runtime.isRunning() for runtime in self.runtimes)

    def _releaseRuntime(self, runtime):
        """Stop, dispose, and forget one exact runtime owned by this manager."""
        lease = next(
            (lease for lease in self._leases if lease.runtime is runtime),
            None,
        )

        if lease is None:
            return

        lease.release()

        self._leases.remove(lease)
        self._advanceWfpRuntimeGeneration()
        if isinstance(runtime, Tun2socks) or runtime is not self._wfpActiveRuntime:
            # A non-primary runtime exit changes the generation but not the
            # selected SOCKS upstream. Refresh the live exclusion snapshot.
            self._wfpBrokerPending = {
                requestId: (backend, self.wfpRuntimeSnapshot.generation)
                for requestId, (backend, _generation) in self._wfpBrokerPending.items()
            }
            self._wfpEndpointPending.clear()
            self._publishWfpEndpointConfig()
        else:
            if self._wfpIpcController is not None:
                # The selected core exit invalidates its upstream and PID list.
                self._wfpIpcController.clearEndpointConfig()
                self._wfpIpcController.stopBroker()
            self._wfpBrokerEndpoint = None
            self._wfpTcpBrokerEndpoint = None
            self._wfpUdpBrokerEndpoint = None
            self._wfpUdpBrokerPending.clear()
            self._wfpBrokerPending.clear()
            self._wfpEndpointPending.clear()
            self._wfpActiveConfiguration = None
            self._wfpActiveRuntime = None

    def stopAll(self):
        """Stop every managed proxy-core and TUN runtime."""
        self.cancelStart()

        if self._leases:
            for lease in reversed(self._leases):
                lease.release()

            self._leases.clear()
            self._advanceWfpRuntimeGeneration()

        if self._wfpIpcController is not None:
            self._wfpIpcController.clearEndpointConfig()
            self._wfpIpcController.stopBroker()
        self._wfpBrokerEndpoint = None
        self._wfpTcpBrokerEndpoint = None
        self._wfpUdpBrokerEndpoint = None
        self._wfpUdpBrokerPending.clear()
        self._wfpBrokerPending.clear()
        self._wfpEndpointPending.clear()
        self._wfpActiveConfiguration = None
        self._wfpActiveRuntime = None

    def cleanup(self):
        """Release resources owned by the core manager."""
        self.cancelStart()
        self.stopAll()

        if self._wfpIpcController is not None:
            self._wfpIpcController.close()
            self._wfpIpcController = None

        if self._dnsResolver is not None:
            dispose = getattr(self._dnsResolver, 'dispose', None)

            if callable(dispose):
                dispose()

            self._dnsResolver = None
