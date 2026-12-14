---
title: "IoUpdateLinkShareAccess"
ko: "링크 공유 접근 갱신"
kind: function
summary: "IoUpdateLinkShareAccess 루틴은 지정한 파일 객체의 공유 접근을 갱신하며, 보통 파일을 열 때 사용한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdatelinkshareaccess"
---

## 공식 설명

> The IoUpdateLinkShareAccess routine updates the share access for the given file object, usually when the file is being opened.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the file object, which usually is being closed by the current thread. |  |
| `ShareAccess` | in, out | A pointer to the common share-access data structure that is associated with FileObject. |  |
| `LinkShareAccess` | in, out, optional | A pointer to the common link share-access data structure (LINK_SHARE_ACCESS) that is associated with FileObject. |  |

## 출처

- Microsoft Learn: [IoUpdateLinkShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdatelinkshareaccess)
