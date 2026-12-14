---
title: "IoRemoveLinkShareAccessEx"
ko: "링크 공유 접근 정보 제거(Ex)"
kind: function
summary: "IoRemoveLinkShareAccessEx 루틴은 지정한 열린 인스턴스에 대해 파일 시스템 Share Access 구조체의 접근 및 공유 접근 정보를 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioremovelinkshareaccessex"
---

## 공식 설명

> The IoRemoveLinkShareAccessEx routine removes the access and share access information in a file system Share Access structure for a given open instance.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1903 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the file object, which usually is being closed by the current thread. |  |
| `ShareAccess` | in, out | A pointer to the common share-access data structure that is associated with FileObject. |  |
| `LinkShareAccess` | in, out, optional | A pointer to the common link share-access data structure (LINK_SHARE_ACCESS) that is associated with FileObject. |  |
| `IoShareAccessFlags` |  | IO_SHARE_ACCESS_NON_PRIMARY_STREAM (0x00000080) specifies that the stream is neither the primary data stream nor a directory stream. |  |

## 출처

- Microsoft Learn: [IoRemoveLinkShareAccessEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioremovelinkshareaccessex)
