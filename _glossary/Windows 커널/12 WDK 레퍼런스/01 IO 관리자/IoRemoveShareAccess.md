---
title: "IoRemoveShareAccess"
ko: "공유 접근 정보 제거"
kind: function
summary: "IoRemoveShareAccess 루틴은 파일 객체의 지정한 열린 인스턴스에 대한 접근 및 공유 접근 정보를 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioremoveshareaccess"
---

## 공식 설명

> The IoRemoveShareAccess routine removes the access and share-access information for a given open instance of a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the file object, which usually is being closed by the current thread. |  |
| `ShareAccess` | in, out | Pointer to the share-access structure that describes how the open file object is currently being accessed. |  |

## 출처

- Microsoft Learn: [IoRemoveShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioremoveshareaccess)
