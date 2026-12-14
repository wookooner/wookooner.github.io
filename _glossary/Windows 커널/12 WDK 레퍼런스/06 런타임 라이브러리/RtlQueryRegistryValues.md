---
title: "RtlQueryRegistryValues"
ko: "레지스트리 값 다중 조회"
kind: function
summary: "RtlQueryRegistryValues 루틴은 호출자가 한 번의 호출로 레지스트리 하위 트리의 여러 값을 조회할 수 있게 한다."
defined_in: "wdm.h · Ntoskrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RTL_QUERY_REGISTRY_ROUTINE]]", "[[RtlZeroMemory]]", "[[ZwEnumerateKey]]", "[[ZwEnumerateValueKey]]", "[[ZwSetValueKey]]", "[[KEY_VALUE_BASIC_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues"
---

## 공식 설명

> The RtlQueryRegistryValues routine allows the caller to query several values from the registry subtree with a single call.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib · Ntoskrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RelativeTo` | in | Specifies whether *Path* is an absolute registry path or is relative to a predefined path as one of the following. \| Value \| Meaning \| \|---\|---\| \| RTL_REGISTRY_ABSOLUTE \| Path is an absolute registry path. \| \|… |  |
| `Path` | in | Pointer to either an absolute registry path or a path relative to the known location specified by the *RelativeTo* parameter. |  |
| `QueryTable` | in, out | Pointer to a table of one or more value names and subkey names in which the caller is interested. | [[RTL_QUERY_REGISTRY_ROUTINE]], [[KEY_VALUE_BASIC_INFORMATION]] |
| `Context` | in, optional | Specifies the value passed as the *Context* parameter of a *QueryRoutine* function each time it is called. |  |
| `Environment` | in, optional | Pointer to the environment used when expanding variable values in REG_EXPAND_SZ registry values, or a NULL pointer (optional). |  |

## 반환값

RtlQueryRegistryValues returns an NTSTATUS code.

## 출처

- Microsoft Learn: [RtlQueryRegistryValues](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
