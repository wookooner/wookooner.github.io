---
title: "srv2.sys"
ko: "SMB 2·3 서버 드라이버"
kind: component
aliases: ["SMBv2 서버", "SMBv2", "SMB 서버"]
summary: "Windows 파일 공유(SMB 2·3)의 서버 쪽을 커널에서 처리하는 드라이버. 요청을 시스템 스레드에서 처리하므로 파일을 열 때 PreviousMode가 KernelMode다."
defined_in: 'C:\Windows\System32\drivers\srv2.sys (SMBv1은 srv.sys, 네트워크 처리는 srvnet.sys)'
related: ["[[Smb2CreateFile]]", "[[SrvGraftName]]", "[[System thread]]", "[[Initiator and Receiver]]", "[[Reparse point]]", "[[ECP]]"]
status: draft
---

## 어떻게 쓰이나

- 클라이언트가 공유 폴더의 파일을 열면 [[Smb2CreateFile]]이 공유 볼륨 핸들을 기준으로 한 **상대 경로**로 `IoCreateFileEx`를 부른다.
- NTFS 심볼릭 링크 정보를 클라이언트에 돌려주려고 `IO_STOP_ON_SYMLINK`로 연다. → [[Reparse point]]

## 헷갈리는 점

- [[System thread|시스템 스레드]]에서 돌기 때문에 INPC 없이도 RequestorMode가 KernelMode다. 원문은 이것을 가장 강력한 Initiator로 꼽았고, CVE-2018-0749가 됐다.
- 수정은 특수한 [[ECP]]를 붙여, 심볼릭 링크가 아닌 리파스 포인트를 걸러내는 방식이었다.

## 확인 방법

- `lm m srv2`
- `sc query srv2`
