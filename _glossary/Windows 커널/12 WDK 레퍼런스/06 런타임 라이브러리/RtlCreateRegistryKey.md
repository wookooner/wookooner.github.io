---
title: "RtlCreateRegistryKey"
ko: "레지스트리 키 생성"
kind: function
summary: "RtlCreateRegistryKey 루틴은 지정한 상대 경로를 따라 레지스트리에 키 객체를 추가한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreateregistrykey"
---

## 공식 설명

> The RtlCreateRegistryKey routine adds a key object in the registry along a given relative path.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RelativeTo` | in | Specifies whether Path is an absolute registry path or is relative to a predefined key path as one of the following. |  |
| `Path` | in | Specifies the registry path according to the RelativeTo value. |  |

## 반환값

RtlCreateRegistryKey returns STATUS_SUCCESS if the key is created.

## 출처

- Microsoft Learn: [RtlCreateRegistryKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcreateregistrykey)
