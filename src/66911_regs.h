/* special function registers for M66911 (Honda PGM-FI, e.g. P13)
 *
 * The instruction set is the 66207 one (66207.op); only the peripheral map
 * differs. There is no public M66911 datasheet: this map is reconstructed
 * from P13 firmware (P13.sym, P13_maps.md). Rules:
 *   0x00-0x2F  core and ports - same as 66207
 *   0x30-0x43  timers 0-3     - kept from 66207 (TMR3 = 0xA000 - EGR duty
 *                               in P13, see P13.sym 3B22)
 *   m_*        confirmed M66911 registers; the high byte of a word gets "H"
 *   ADCRnH     high bytes read by P13 as A/D channels - kept from 66207
 *   sfr_XX     66207 SFR address whose M66911 function is unknown
 */
{
	i=0x00;
	makesfr("ASSP"); makesfr("SSPH");
	makesfr("ALRB"); makesfr("LRBH");
	makesfr("PSW"); makesfr("zp_PSWH");
	makesfr("ACC");   makesfr("ACCH");
	i=0x10; makesfr("SBYCON"); makesfr("WDT");
	makesfr("PRPHF"); makesfr("STPACP");
	i=0x18; makesfr("IRQ"); makesfr("IRQH");
	makesfr("IE"); makesfr("IEH"); makesfr("EXICON");
	i=0x20; makesfr("P0"); makesfr("P0IO"); makesfr("P1"); makesfr("P1IO");
	makesfr("P2"); makesfr("P2IO"); makesfr("P2SF");
	i=0x28; makesfr("P3"); makesfr("P3IO"); makesfr("P3SF");
	i=0x2c; makesfr("P4"); makesfr("P4IO"); makesfr("P4SF");
	makesfr("P5");
	makesfr("TM0"); makesfr("TM0H"); makesfr("TMR0"); makesfr("TMR0H");
	makesfr("TM1"); makesfr("TM1H"); makesfr("TMR1"); makesfr("TMR1H");
	makesfr("TM2"); makesfr("TM2H"); makesfr("TMR2"); makesfr("TMR2H");
	makesfr("TM3"); makesfr("TM3H"); makesfr("TMR3"); makesfr("TMR3H");
	makesfr("TCON0"); makesfr("TCON1"); makesfr("TCON2"); makesfr("TCON3");
	i=0x44; makesfr("m_cnt44"); makesfr("m_cnt44H");	/* loaded 0xFFFF at start */
	makesfr("m_tmr46"); makesfr("m_tmr46H");		/* timer, loaded 0xF63B */
	i=0x48; makesfr("sfr_48"); makesfr("sfr_49"); makesfr("sfr_4A");
	i=0x4c; makesfr("m_inj1"); makesfr("m_inj1H");		/* injector timers, count down to 0xFFFF */
	makesfr("m_inj2"); makesfr("m_inj2H");
	makesfr("m_inj3"); makesfr("m_inj3H");
	makesfr("m_inj4"); makesfr("m_inj4H");
	makesfr("sfr_54"); makesfr("sfr_55");
	makesfr("m_frt"); makesfr("m_frtH");			/* free-running 16-bit counter, time base */
	makesfr("m_cap"); makesfr("m_capH");			/* crank event capture */
	i=0x60; makesfr("sfr_60"); makesfr("ADCR0H");
	makesfr("m_ign1"); makesfr("m_ign1H");			/* ignition timers (dwell/spark) */
	makesfr("m_ign2"); makesfr("m_ign2H");
	makesfr("m_adc_ctl"); makesfr("ADCR3H");		/* A/D control: channel codes */
	makesfr("sfr_68"); makesfr("ADCR4H");
	makesfr("sfr_6A"); makesfr("ADCR5H");
	makesfr("sfr_6C"); makesfr("ADCR6H");
	makesfr("sfr_6E"); makesfr("ADCR7H");
	makesfr("m_adc_w0"); makesfr("m_adc_w0H");		/* 16-bit A/D results */
	makesfr("m_adc_w1"); makesfr("m_adc_w1H");
	makesfr("m_adc_map"); makesfr("m_adc_mapH");		/* MAP */
	makesfr("m_adc_tps"); makesfr("m_adc_tpsH");		/* TPS */
	makesfr("m_ser_cfg0"); makesfr("m_ser_cfg1");		/* serial port setup 0x78-0x7B */
	makesfr("m_ser_cfg2"); makesfr("m_ser_cfg3");
	makesfr("m_ser_tx"); makesfr("m_ser_rx");		/* serial tx / rx buffers */
	makesfr("m_ser_stat");					/* serial status, bit 3 = byte received */
/**/
   i=0x80;
   makesfr("pr0_X1");  makesfr("pr0_X1H");
   makesfr("pr0_X2");  makesfr("pr0_X2H");
   makesfr("pr0_DP");  makesfr("pr0_DPH");
   makesfr("pr0_USP"); makesfr("pr0_USPH");
   makesfr("pr1_X1");  makesfr("pr1_X1H");
   makesfr("pr1_X2");  makesfr("pr1_X2H");
   makesfr("pr1_DP");  makesfr("pr1_DPH");
   makesfr("pr1_USP"); makesfr("pr1_USPH");
   makesfr("pr2_X1");  makesfr("pr2_X1H");
   makesfr("pr2_X2");  makesfr("pr2_X2H");
   makesfr("pr2_DP");  makesfr("pr2_DPH");
   makesfr("pr2_USP"); makesfr("pr2_USPH");
   makesfr("pr3_X1");  makesfr("pr3_X1H");
   makesfr("pr3_X2");  makesfr("pr3_X2H");
   makesfr("pr3_DP");  makesfr("pr3_DPH");
   makesfr("pr3_USP"); makesfr("pr3_USPH");
   makesfr("pr4_X1");  makesfr("pr4_X1H");
   makesfr("pr4_X2");  makesfr("pr4_X2H");
   makesfr("pr4_DP");  makesfr("pr4_DPH");
   makesfr("pr4_USP"); makesfr("pr4_USPH");
   makesfr("pr5_X1");  makesfr("pr5_X1H");
   makesfr("pr5_X2");  makesfr("pr5_X2H");
   makesfr("pr5_DP");  makesfr("pr5_DPH");
   makesfr("pr5_USP"); makesfr("pr5_USPH");
   makesfr("pr6_X1");  makesfr("pr6_X1H");
   makesfr("pr6_X2");  makesfr("pr6_X2H");
   makesfr("pr6_DP");  makesfr("pr6_DPH");
   makesfr("pr6_USP"); makesfr("pr6_USPH");
   makesfr("pr7_X1");  makesfr("pr7_X1H");
   makesfr("pr7_X2");  makesfr("pr7_X2H");
   makesfr("pr7_DP");  makesfr("pr7_DPH");
   makesfr("pr7_USP"); makesfr("pr7_USPH");
 /**/
}
