---
title: "partmgr.sys"
ko: "파티션 관리자 드라이버"
kind: "file"
aliases: []
summary: "디스크 파티션과 관련된 관리 작업을 담당하는 Windows 시스템 드라이버다."
defined_in: "Windows 파일·스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

디스크 파티션과 관련된 관리 작업을 담당하는 Windows 시스템 드라이버다.

## 헷갈리는 점

파티션, 볼륨, 파일 시스템을 같은 객체로 간주하지 않는다.

## 확인 방법

수집 문헌 085번(「Bochspwn Revolutions: Further Advancements in Detecting Kernel Infoleaks with x86 Emulation」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture).
