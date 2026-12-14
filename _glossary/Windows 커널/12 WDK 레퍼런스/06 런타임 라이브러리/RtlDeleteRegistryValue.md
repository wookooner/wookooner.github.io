---
title: "RtlDeleteRegistryValue"
ko: "레지스트리 값 삭제"
kind: function
summary: "RtlDeleteRegistryValue 루틴은 지정한 상대 경로를 따라 레지스트리에서 지정한 항목 이름과 관련 값을 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtldeleteregistryvalue"
---

## 공식 설명

> The RtlDeleteRegistryValue routine removes the specified entry name and the associated values from the registry along the given relative path.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RelativeTo` | in | Specifies whether Path is an absolute registry path or is relative to a predefined key path as one of the following. |  |
| `Path` | in | Specifies the registry path according to the RelativeTo value. |  |
| `ValueName` | in | Pointer to the value name to be removed from the registry. |  |

## 반환값

RtlDeleteRegistryValue returns STATUS_SUCCESS if the value entry was deleted.

## 출처

- Microsoft Learn: [RtlDeleteRegistryValue](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtldeleteregistryvalue)
