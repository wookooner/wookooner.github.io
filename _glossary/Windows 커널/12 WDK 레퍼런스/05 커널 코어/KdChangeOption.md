---
title: "KdChangeOption"
ko: "커널 디버깅 옵션 변경"
kind: function
summary: "KdChangeOption 루틴은 커널 디버깅과 관련된 커널 상태에 접근하고 이를 변경한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdchangeoption"
---

## 공식 설명

> The KdChangeOption routine accesses and changes state in the kernel that is related to kernel debugging.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows Server 2003 with Service Pack 1 (SP1) and later versions of Windows and Windows Server. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Option` | in | A value from the KD_OPTION enumeration that indicates the kernel state to access and change. |  |
| `InBufferBytes` | in, optional | The size, in bytes, of the buffer at InBuffer. |  |
| `InBuffer` | in | A pointer to a caller-allocated input buffer that contains information about the kernel state to change. |  |
| `OutBufferBytes` | in, optional | The size, in bytes, of the buffer at OutBuffer. |  |
| `OutBuffer` | out | A pointer to a caller-allocated output buffer in which information that pertains to the kernel state is returned. |  |
| `OutBufferNeeded` | out, optional |  |  |

## 반환값

KdChangeOption returns STATUS_SUCCESS if it successfully carried out the requested operation.

## 출처

- Microsoft Learn: [KdChangeOption](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kdchangeoption)
