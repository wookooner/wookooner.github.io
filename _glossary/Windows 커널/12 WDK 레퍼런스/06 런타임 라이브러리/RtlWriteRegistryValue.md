---
title: "RtlWriteRegistryValue"
ko: "레지스트리 값 쓰기"
kind: function
summary: "RtlWriteRegistryValue 루틴은 호출자가 제공한 데이터를 지정한 상대 경로의 주어진 값 이름으로 레지스트리에 쓴다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlwriteregistryvalue"
---

## 공식 설명

> The RtlWriteRegistryValue routine writes caller-supplied data into the registry along the specified relative path at the given value name.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RelativeTo` | in | Specifies whether Path is an absolute registry path or is relative to a predefined path as one of the following. |  |
| `Path` | in | Pointer to either an absolute registry path or a path relative to the known location specified by the RelativeTo parameter. |  |
| `ValueName` | in | Pointer to the name of a subkey or value entry to be written into the registry. |  |
| `ValueType` | in | Specifies a REG_XXX value that determines the type of the ValueName parameter. |  |
| `ValueData` | in, optional | Pointer to the name of a subkey or values for its value entries (or both) to be written into the registry. |  |
| `ValueLength` | in | Specifies the number of bytes of ValueData to be written into the registry. |  |

## 반환값

RtlWriteRegistryValue returns the status of the operation, either STATUS_SUCCESS or an error status.

## 출처

- Microsoft Learn: [RtlWriteRegistryValue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlwriteregistryvalue)
