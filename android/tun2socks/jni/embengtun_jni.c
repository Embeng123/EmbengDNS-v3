/* Bridge JNI EmbengDNS -> hev-socks5-tunnel (tag 2.11.0).
 *
 * Kontrak dari Kotlin (object com.embengdns.v3.Tun2socks):
 *   nativeStart(configPath: String, fd: Int): Int   -> 0 = jalan, -1 = gagal
 *   nativeStop()
 *
 * API C hev 2.11.0 yang sebenarnya (include/hev-socks5-tunnel.h):
 *   int  hev_socks5_tunnel_main(const char *config_path, int tun_fd);
 *   void hev_socks5_tunnel_quit(void);
 * hev_socks5_tunnel_main() itu BLOCKING (jalan sampai quit dipanggil),
 * jadi ia dijalankan di thread sendiri.
 *
 * KEAMANAN STOP (perbaikan crash "aplikasi terus berhenti" saat PUTUSKAN,
 * 2026-12-06): hev_socks5_tunnel_quit() di 2.11.0 menulis ke event-pipe
 * internal dan MENG-ASSERT hasil write-nya; bila main hev sudah keburu
 * berhenti sendiri (init gagal / error internal), quit bisa abort atau
 * malah menunggu selamanya di loop penunggu pipe-nya. Karena itu:
 *   - thread kerja DETACHED, tidak pernah di-join dari nativeStop;
 *   - thread kerja menandai hev_exited begitu main() kembali;
 *   - nativeStop TIDAK memanggil quit bila main sudah berhenti, dan
 *     memanggil quit dari thread penolong terpisah — nativeStop tidak
 *     pernah memblokir thread pemanggil (teardown service).
 *
 * Watermark Embeng ditanam di sini juga.
 *
 * PERBAIKAN IKON VPN KETINGGALAN NYALA (2026-12-07): fd TUN yang
 * diserahkan Kotlin sudah di-detach, jadi satu-satunya pemiliknya
 * adalah hev. Bila hev tidak berhenti / tidak menutup fd-nya, interface
 * TUN tetap hidup dan ikon kunci VPN tidak hilang walau service sudah
 * stop. Karena itu bridge ini melacak fd TUN sesi aktif
 * (current_tun_fd): nativeStart menutup fd bila gagal mulai, dan
 * nativeStop menutup fd bila masih terbuka setelah quit — supaya TUN
 * benar-benar mati.
 */
#include <fcntl.h>
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <hev-socks5-tunnel.h>

__attribute__((used)) static const char embengtun_signature[] =
    "libembengtun.so :: EmbengDNS tun bridge :: (c) Embeng";

struct thread_data {
    char *path;
    int fd;
};

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static int session_active;          /* start issued, session not yet reset */
static volatile int hev_exited = 1; /* work thread is NOT inside main() */
static int quit_sent;               /* quit already dispatched for session */
static int current_tun_fd = -1;     /* fd TUN sesi aktif; ditutup di nativeStop */

static void *
thread_handler (void *data)
{
    struct thread_data *td = data;

    hev_exited = 0;
    hev_socks5_tunnel_main (td->path, td->fd);

    free (td->path);
    free (td);
    hev_exited = 1;
    return NULL;
}

static void *
quit_handler (void *data)
{
    (void)data;
    hev_socks5_tunnel_quit ();
    return NULL;
}

static int
spawn_detached (void *(*fn) (void *), void *arg)
{
    pthread_t th;
    pthread_attr_t attr;
    int rc;

    pthread_attr_init (&attr);
    pthread_attr_setdetachstate (&attr, PTHREAD_CREATE_DETACHED);
    rc = pthread_create (&th, &attr, fn, arg);
    pthread_attr_destroy (&attr);
    return rc;
}

JNIEXPORT jint JNICALL
Java_com_embengdns_v3_Tun2socks_nativeStart (JNIEnv *env, jobject thiz,
                                                 jstring config_path, jint fd)
{
    struct thread_data *td;
    const char *path;
    int rc = -1;

    (void)thiz;

    pthread_mutex_lock (&mutex);

    if (session_active) {
        if (!hev_exited)
            goto out; /* sesi sebelumnya masih jalan / sedang berhenti */
        /* Sesi sebelumnya sudah tuntas: reset sebelum mulai lagi. */
        session_active = 0;
        quit_sent = 0;
        if (current_tun_fd >= 0) {
            if (fcntl (current_tun_fd, F_GETFD) >= 0)
                close (current_tun_fd);
            current_tun_fd = -1;
        }
    }

    path = (*env)->GetStringUTFChars (env, config_path, NULL);
    if (!path)
        goto out;

    td = malloc (sizeof (*td));
    if (td) {
        td->path = strdup (path);
        td->fd = (int)fd;
    }
    (*env)->ReleaseStringUTFChars (env, config_path, path);
    if (!td || !td->path) {
        free (td);
        goto out;
    }

    hev_exited = 0; /* tutup celah: stop tepat setelah start */
    if (spawn_detached (thread_handler, td) != 0) {
        hev_exited = 1;
        free (td->path);
        free (td);
        goto out;
    }

    session_active = 1;
    quit_sent = 0;
    current_tun_fd = (int)fd;
    rc = 0;
out:
    if (rc != 0 && fd >= 0) {
        /* Gagal mulai: fd TUN sudah di-detach Kotlin dan tidak ada
         * yang memilikinya lagi — tutup supaya interface TUN mati
         * dan fd tidak bocor (ikon VPN ketinggalan nyala). */
        close ((int)fd);
    }
    pthread_mutex_unlock (&mutex);
    return rc;
}

JNIEXPORT void JNICALL
Java_com_embengdns_v3_Tun2socks_nativeStop (JNIEnv *env, jobject thiz)
{
    int i;

    (void)env;
    (void)thiz;

    pthread_mutex_lock (&mutex);

    /* Hanya kirim quit bila main hev BENAR-BENAR masih jalan, dan hanya
     * sekali per sesi. Quit dijalankan thread penolong supaya loop
     * penunggu internal hev tidak menahan thread pemanggil. */
    if (session_active && !hev_exited && !quit_sent) {
        if (spawn_detached (quit_handler, NULL) == 0)
            quit_sent = 1;
    }

    pthread_mutex_unlock (&mutex);

    /* Tunggu main hev benar-benar berhenti (maks ~5 detik) supaya urutan
     * teardown di service aman: SOCKS/SSH tidak ditutup selagi hev masih
     * memakainya. Kalau hev macet, menyerah setelah batas ini — thread
     * hev detached, tidak menahan siapa-siapa, proses tetap sehat. */
    for (i = 0; i < 100 && !hev_exited; i++)
        usleep (50 * 1000);

    pthread_mutex_lock (&mutex);
    if (current_tun_fd >= 0) {
        /* Tutup fd TUN sesi ini bila masih terbuka. Dua kasus:
         * - hev macet (belum keluar): penutupan membangunkan loop
         *   I/O-nya supaya main kembali;
         * - hev sudah berhenti tapi tidak menutup fd-nya: inilah
         *   yang mematikan interface TUN (ikon VPN hilang).
         * fcntl memastikan kita hanya menutup fd yang memang masih
         * terbuka (bukan nomor fd yang sudah dipakai ulang). */
        if (fcntl (current_tun_fd, F_GETFD) >= 0)
            close (current_tun_fd);
        current_tun_fd = -1;
    }
    pthread_mutex_unlock (&mutex);

    /* Beri hev waktu sebentar untuk keluar setelah fd ditutup paksa. */
    for (i = 0; i < 40 && !hev_exited; i++)
        usleep (50 * 1000);

    /* Reset status sesi bila hev sudah berhenti, supaya nativeStart
     * berikutnya mulai bersih tanpa harus menunggu reset di sana.
     * Bila hev masih macet, session_active tetap 1 supaya nativeStart
     * menolak sesi baru (penjaga yang sama seperti sebelumnya). */
    pthread_mutex_lock (&mutex);
    if (hev_exited) {
        session_active = 0;
        quit_sent = 0;
    }
    pthread_mutex_unlock (&mutex);
}
