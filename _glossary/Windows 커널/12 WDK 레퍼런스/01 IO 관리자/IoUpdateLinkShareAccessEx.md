---
title: "IoUpdateLinkShareAccessEx"
ko: "링크 공유 접근 갱신(Ex)"
kind: function
summary: "IoUpdateLinkShareAccessEx 루틴은 지정한 파일 객체의 공유 접근을 갱신하며, 보통 파일을 열 때 사용한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoCheckLinkShareAccess]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdatelinkshareaccessex"
---

## 공식 설명

> The IoUpdateLinkShareAccessEx routine updates the share access for the given file object, usually when the file is being opened.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1903 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |
| `ShareAccess` |  |  |  |
| `LinkShareAccess` |  |  |  |
| `IoShareAccessFlags` |  | IO_SHARE_ACCESS_NON_PRIMARY_STREAM (0x00000080) specifies that the stream is neither the primary data stream nor a directory stream. |  |

## 출처

- Microsoft Learn: [IoUpdateLinkShareAccessEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdatelinkshareaccessex)
