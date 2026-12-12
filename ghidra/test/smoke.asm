; Synthetic ROM for the OKI66911 Ghidra module smoke test (CI).
; Build: asm662 -m 66911 smoke.asm smoke.bin
; Checks the P13 VCAL return-DD ABI (oki66911_p13.slaspec) and M66911 SFR
; names. Not a real ECU program.
                org 0000h
                dw      start                   ; 00 RESET
                dw      stub, stub, stub, stub  ; 02 BRK, 04 WDT, 06 NMI, 08 INT0
                dw      crank                   ; 0A CRANK
                dw      stub, stub, stub, stub  ; 0C-12
                dw      stub, stub, stub, stub  ; 14-1A
                dw      stub, stub              ; 1C-1E
                dw      serial                  ; 20 SERIAL
                dw      stub, stub, stub        ; 22-26
                dw      svc_byte, svc_word      ; VCAL 0, 1
                dw      svc_byte, svc_word      ; VCAL 2, 3
                dw      stub, svc_word          ; VCAL 4, 5
                dw      svc_word, stub          ; VCAL 6, 7

                org 0038h
start:          lb      a, #12h                 ; DD=0
                vcal    1                       ; P13 ABI: returns with DD=1
                db      0d5h, 0c0h              ; ST A, 0c0h (word store)
                vcal    0                       ; P13 ABI: returns with DD=0
                db      0d5h, 0c2h              ; STB A, 0c2h (byte store)
                l       a, m_cap                ; DD=1, M66911 SFR
                st      a, m_ign1
                cal     sub1
                sj      $

sub1:           lb      a, #0
                rt

svc_word:       clr     a                       ; DD=1
                rt
svc_byte:       lb      a, #0                   ; DD=0
                rt
crank:          rti
serial:         rti
stub:           rti

; PSWH aliases. Exercise carry inversion (RX) and direct Z writes (P0IO.3).
                org 0100h
                sc
                xorb    PSWH, #080h
                jlt     badflag
                sc
                mb      PSWH.6, C
                jne     badflag
                xorb    PSWH, #040h
                jne     goodflag
badflag:        rc
goodflag:       rt

                org 0120h
                lb      a, #0
                l       a, #100h
                rt
