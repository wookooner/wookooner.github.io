---
title: "PROCESS_MITIGATION_POLICY"
ko: "프로세스 완화 정책"
kind: type
summary: "프로세스 완화 정책을 열거한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ne-ntddk-_process_mitigation_policy"
---

## 공식 설명

> Enumerates process mitigation policies.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 값

- [[PROCESS_MITIGATION_POLICY.ProcessDEPPolicy|ProcessDEPPolicy]] — ProcessDEPPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessASLRPolicy|ProcessASLRPolicy]] — ProcessASLRPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessDynamicCodePolicy|ProcessDynamicCodePolicy]] — ProcessDynamicCodePolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessStrictHandleCheckPolicy|ProcessStrictHandleCheckPolicy]] — ProcessStrictHandleCheckPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessSystemCallDisablePolicy|ProcessSystemCallDisablePolicy]] — ProcessSystemCallDisablePolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessMitigationOptionsMask|ProcessMitigationOptionsMask]] — ProcessMitigationOptionsMask 상수
- [[PROCESS_MITIGATION_POLICY.ProcessExtensionPointDisablePolicy|ProcessExtensionPointDisablePolicy]] — ProcessExtensionPointDisablePolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessControlFlowGuardPolicy|ProcessControlFlowGuardPolicy]] — ProcessControlFlowGuardPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessSignaturePolicy|ProcessSignaturePolicy]] — ProcessSignaturePolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessFontDisablePolicy|ProcessFontDisablePolicy]] — ProcessFontDisablePolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessImageLoadPolicy|ProcessImageLoadPolicy]] — ProcessImageLoadPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessSystemCallFilterPolicy|ProcessSystemCallFilterPolicy]] — ProcessSystemCallFilterPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessPayloadRestrictionPolicy|ProcessPayloadRestrictionPolicy]] — ProcessPayloadRestrictionPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessChildProcessPolicy|ProcessChildProcessPolicy]] — ProcessChildProcessPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessSideChannelIsolationPolicy|ProcessSideChannelIsolationPolicy]] — ProcessSideChannelIsolationPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessUserShadowStackPolicy|ProcessUserShadowStackPolicy]] — ProcessUserShadowStackPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessRedirectionTrustPolicy|ProcessRedirectionTrustPolicy]] — ProcessRedirectionTrustPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessUserPointerAuthPolicy|ProcessUserPointerAuthPolicy]] — ProcessUserPointerAuthPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessSEHOPPolicy|ProcessSEHOPPolicy]] — ProcessSEHOPPolicy 상수
- [[PROCESS_MITIGATION_POLICY.ProcessActivationContextTrustPolicy|ProcessActivationContextTrustPolicy]] — ProcessActivationContextTrustPolicy 상수
- [[PROCESS_MITIGATION_POLICY.MaxProcessMitigationPolicy|MaxProcessMitigationPolicy]] — MaxProcessMitigationPolicy 상수

## 출처

- Microsoft Learn: [PROCESS_MITIGATION_POLICY](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ne-ntddk-_process_mitigation_policy)
