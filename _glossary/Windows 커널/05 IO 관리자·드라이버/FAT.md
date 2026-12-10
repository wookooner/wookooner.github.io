---
title: "FAT"
ko: "FAT 파일 시스템 드라이버"
kind: component
aliases: ["fastfat.sys", "FAT32"]
summary: "USB 메모리 같은 이동식 미디어에 주로 쓰는 단순한 파일 시스템과 그 드라이버 fastfat.sys. 파일별 보안 설명자(ACL)가 없다."
defined_in: 'C:\Windows\System32\drivers\fastfat.sys (exFAT는 별도 드라이버 exfat.sys)'
related: ["[[NTFS]]", "[[File system driver]]", "[[Initiator and Receiver]]"]
status: draft
---

## 어떻게 쓰이나

- 다른 운영체제·기기와 주고받는 이동식 미디어 호환용으로 쓰인다.

## 헷갈리는 점

- ACL이 없어서 파일 단위 접근 검사를 할 대상이 없다. 그래도 P0 글에서는 [[NTFS]]와 함께 IRP_MJ_CREATE의 모드를 올바르게 다루는 "진짜" 파일 시스템 드라이버로 언급된다.

## 확인 방법

- `lm m fastfat`
