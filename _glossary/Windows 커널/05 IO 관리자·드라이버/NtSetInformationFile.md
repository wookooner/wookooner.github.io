---
title: "NtSetInformationFile"
ko: "파일 정보 변경"
kind: function
aliases: ["ZwSetInformationFile", "FileRenameInformation", "FILE_RENAME_INFORMATION", "IopOpenLinkOrRenameTarget"]
summary: "열린 파일의 정보(이름, 크기, 삭제 표시 등)를 바꾸는 시스템 서비스. 이름 바꾸기에서는 대상 경로를 커널이 대신 연다."
defined_in: "ntoskrnl.exe · 시스템 서비스 (ZwSetInformationFile은 wdm.h)"
related: ["[[System call]]", "[[IoCreateFile]]", "[[IO_STATUS_BLOCK]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- `NtSetInformationFile(Handle, &IoStatus, Buffer, Length, FileInformationClass)`. 클래스 예: `FileRenameInformation`, `FileDispositionInformation`, `FileEndOfFileInformation`.
- 이름 바꾸기에서는 내부의 `IopOpenLinkOrRenameTarget`이 대상 경로를 `IoCreateFileEx`(INPC + 보통 IFAC + `IO_OPEN_TARGET_DIRECTORY`)로 연다. → [[IoCreateFile]]
- 커널 자신이 Initiator가 되는 예다. 원래 파일과 다른 볼륨으로는 옮길 수 없지만, 사용자는 **대상 전체 경로**를 지정할 수 있다. → [[Access mode mismatch]]

## 헷갈리는 점

- 정보 클래스마다 처리 경로가 완전히 다르다. 보안 분석은 클래스별로 해야 한다.

## 확인 방법

- `bp nt!IopOpenLinkOrRenameTarget` 후 이름 바꾸기 실행 → `kb`
