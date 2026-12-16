//go:build !integration

package notifier

import (
	"crypto"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/ownmfa/hermes/pkg/cache"
	"github.com/ownmfa/hermes/pkg/consterr"
	"github.com/ownmfa/hermes/pkg/key"
	"github.com/ownmfa/hermes/pkg/notify"
	"github.com/ownmfa/hermes/pkg/oath"
	"github.com/ownmfa/hermes/pkg/queue"
	"github.com/ownmfa/hermes/pkg/test/random"
	"github.com/ownmfa/hermes/proto/go/message"
	"github.com/ownmfa/proto/go/api"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"
)

const errTestProc consterr.Error = "notifier: test processor error"

func TestNotifyMessages(t *testing.T) {
	t.Parallel()

	app := random.App("not", uuid.NewV7().String())
	app.PushoverKey = ""
	smsIdentity := random.SMSIdentity("not", app.GetOrgId(), app.GetId())
	pushoverIdentity := random.PushoverIdentity("not", app.GetOrgId(), app.GetId())
	emailIdentity := random.EmailIdentity("not", app.GetOrgId(), app.GetId())
	traceID := uuid.NewV7()

	appByKey := random.App("not", uuid.NewV7().String())
	appByKey.PushoverKey = random.String(30)
	identityByKey := random.PushoverIdentity("not", appByKey.GetOrgId(), appByKey.GetId())

	knownKey, err := hex.DecodeString("b76c5da0d71b5646ed38b483532cded2622d07" +
		"2a5d175030b6540169b7380d58")
	require.NoError(t, err)

	tests := []struct {
		inpNIn                *message.NotifierIn
		inpApp                *api.App
		inpIdentity           *api.Identity
		inpExpire             time.Duration
		inpSMSTimes           int
		inpPushoverTimes      int
		inpPushoverByAppTimes int
		inpEmailTimes         int
	}{
		{
			message.NotifierIn_builder{
				OrgId: &app.OrgId, AppId: &app.Id, IdentityId: &smsIdentity.Id,
				TraceId: traceID[:],
			}.Build(), app, smsIdentity, smsPushoverExpire, 1, 0, 0, 0,
		},
		{
			message.NotifierIn_builder{
				OrgId: &app.OrgId, AppId: &app.Id,
				IdentityId: &pushoverIdentity.Id, TraceId: traceID[:],
			}.Build(), app, pushoverIdentity, smsPushoverExpire, 0, 1, 0, 0,
		},
		{
			message.NotifierIn_builder{
				OrgId: &appByKey.OrgId, AppId: &appByKey.Id,
				IdentityId: &identityByKey.Id, TraceId: traceID[:],
			}.Build(), appByKey, identityByKey, smsPushoverExpire, 0, 0, 1, 0,
		},
		{
			message.NotifierIn_builder{
				OrgId: &app.OrgId, AppId: &app.Id, IdentityId: &emailIdentity.Id,
				TraceId: traceID[:],
			}.Build(), app, emailIdentity, emailExpire, 0, 0, 0, 1,
		},
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("Can notify %+v", test), func(t *testing.T) {
			t.Parallel()

			nInQueue := queue.NewFake()
			nInSub, err := nInQueue.Subscribe("")
			require.NoError(t, err)

			var wg sync.WaitGroup
			wg.Add(1)

			otp := &oath.OTP{
				Algorithm: oath.HOTP, Hash: crypto.SHA1, Digits: 6,
				Key: knownKey,
			}

			ctrl := gomock.NewController(t)
			identityer := NewMockidentityer(ctrl)
			identityer.EXPECT().Read(gomock.Any(), test.inpNIn.GetIdentityId(),
				test.inpNIn.GetOrgId(), test.inpNIn.GetAppId()).
				Return(test.inpIdentity, otp, nil).Times(1)

			cacher := cache.NewMockCacher[int64](ctrl)
			cacher.EXPECT().Incr(gomock.Any(), key.HOTPCounter(
				test.inpNIn.GetOrgId(), test.inpNIn.GetAppId(),
				test.inpNIn.GetIdentityId(),
			)).Return(int64(5), nil).Times(1)
			cacher.EXPECT().SetIfNotExistTTL(gomock.Any(), key.Expire(
				test.inpNIn.GetOrgId(), test.inpNIn.GetAppId(),
				test.inpNIn.GetIdentityId(), "861821",
			), int64(1), test.inpExpire).
				Return(nil).Times(1)

			apper := NewMockapper(ctrl)
			apper.EXPECT().Read(gomock.Any(), test.inpNIn.GetAppId(),
				test.inpNIn.GetOrgId()).Return(test.inpApp, nil).Times(1)

			notifier := notify.NewMockNotifier(ctrl)
			notifier.EXPECT().SMS(gomock.Any(),
				smsIdentity.GetSmsMethod().GetPhone(), test.inpApp.GetDisplayName(),
				"861821").Return(nil).Times(test.inpSMSTimes)
			notifier.EXPECT().Pushover(gomock.Any(),
				pushoverIdentity.GetPushoverMethod().GetPushoverKey(),
				test.inpApp.GetDisplayName(), "861821").Return(nil).
				Times(test.inpPushoverTimes)
			notifier.EXPECT().PushoverByApp(gomock.Any(),
				test.inpApp.GetPushoverKey(),
				identityByKey.GetPushoverMethod().GetPushoverKey(), gomock.Any(),
				gomock.Any()).Return(nil).Times(test.inpPushoverByAppTimes)
			notifier.EXPECT().Email(gomock.Any(), test.inpApp.GetDisplayName(),
				test.inpApp.GetEmail(), emailIdentity.GetEmailMethod().GetEmail(),
				gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).
				Times(test.inpEmailTimes)

			eventer := NewMockeventer(ctrl)
			eventer.EXPECT().Create(gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ any, _ any) error {
					defer wg.Done()

					return nil
				}).Times(1)

			not := Notifier{
				appDAO:   apper,
				identDAO: identityer,
				evDAO:    eventer,
				cache:    cacher,

				notQueue: nInQueue,
				nInSub:   nInSub,

				notify: notifier,
			}
			go func() {
				not.notifyMessages()
			}()

			bNIn, err := proto.Marshal(test.inpNIn)
			require.NoError(t, err)
			t.Logf("bNIn: %s", bNIn)

			require.NoError(t, nInQueue.Publish("", bNIn))
			wg.Wait()
		})
	}
}

func TestNotifyMessagesError(t *testing.T) {
	t.Parallel()

	app := random.App("not", uuid.NewV7().String())
	app.PushoverKey = ""
	smsIdentity := random.SMSIdentity("not", app.GetOrgId(), app.GetId())
	pushoverIdentity := random.PushoverIdentity("not", app.GetOrgId(), app.GetId())
	emailIdentity := random.EmailIdentity("not", app.GetOrgId(), app.GetId())

	badTemplApp := random.App("not", uuid.NewV7().String())
	badTemplApp.SubjectTemplate = `{{if`

	knownKey, err := hex.DecodeString("b76c5da0d71b5646ed38b483532cded2622d07" +
		"2a5d175030b6540169b7380d58")
	require.NoError(t, err)

	otp := &oath.OTP{
		Algorithm: oath.HOTP, Hash: crypto.SHA1, Digits: 6,
		Key: knownKey,
	}

	tests := []struct {
		inpNIn                   *message.NotifierIn
		inpIdentity              *api.Identity
		inpIdentityErr           error
		inpIdentityTimes         int
		inpIncrErr               error
		inpIncrTimes             int
		inpOTP                   *oath.OTP
		inpApp                   *api.App
		inpAppErr                error
		inpAppTimes              int
		inpExpire                time.Duration
		inpSetIfNotExistTTLErr   error
		inpSetIfNotExistTTLTimes int
		inpSMSErr                error
		inpSMSTimes              int
		inpPushoverErr           error
		inpPushoverTimes         int
		inpEmailErr              error
		inpEmailTimes            int
		inpNotifyTimes           int
	}{
		// Bad payload.
		{
			nil, nil, nil, 0, nil, 0, nil, nil, nil, 0, -1, nil, 0, nil, 0, nil,
			0, nil, 0, 0,
		},
		// Identityer error.
		{
			message.NotifierIn_builder{}.Build(), smsIdentity, errTestProc, 1,
			nil, 0, nil, nil, nil, 0, -1, nil, 0, nil, 0, nil, 0, nil, 0, 0,
		},
		// Cacher Incr error.
		{
			message.NotifierIn_builder{}.Build(), smsIdentity, nil, 1,
			errTestProc, 1, nil, nil, nil, 0, -1, nil, 0, nil, 0, nil, 0, nil,
			0, 0,
		},
		// OTP error.
		{
			message.NotifierIn_builder{}.Build(), smsIdentity, nil, 1, nil, 1,
			&oath.OTP{}, nil, nil, 0, -1, nil, 0, nil, 0, nil, 0, nil, 0, 0,
		},
		// Apper error.
		{
			message.NotifierIn_builder{}.Build(), smsIdentity, nil, 1, nil, 1,
			otp, nil, errTestProc, 1, -1, nil, 0, nil, 0, nil, 0, nil, 0, 0,
		},
		// Templates error.
		{
			message.NotifierIn_builder{}.Build(), pushoverIdentity, nil, 1, nil,
			1, otp, badTemplApp, nil, 1, -1, nil, 0, nil, 0, nil, 0, nil, 0, 0,
		},
		// Cacher SetIfNotExistTTL error.
		{
			message.NotifierIn_builder{}.Build(), smsIdentity, nil, 1, nil, 1,
			otp, app, nil, 1, smsPushoverExpire, errTestProc, 1, nil, 0, nil, 0,
			nil, 0, 0,
		},
		// Notifier SMS error.
		{
			message.NotifierIn_builder{}.Build(), smsIdentity, nil, 1, nil, 1,
			otp, app, nil, 1, smsPushoverExpire, nil, 1, errTestProc, 1, nil, 0,
			nil, 0, 1,
		},
		// Notifier Pushover error.
		{
			message.NotifierIn_builder{}.Build(), pushoverIdentity, nil, 1, nil,
			1, otp, app, nil, 1, smsPushoverExpire, nil, 1, nil, 0, errTestProc,
			1, nil, 0, 1,
		},
		// Notifier email error.
		{
			message.NotifierIn_builder{}.Build(), emailIdentity, nil, 1, nil, 1,
			otp, app, nil, 1, emailExpire, nil, 1, nil, 0, nil, 0, errTestProc,
			1, 1,
		},
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("Can notify %+v", test), func(t *testing.T) {
			t.Parallel()

			nInQueue := queue.NewFake()
			nInSub, err := nInQueue.Subscribe("")
			require.NoError(t, err)

			var wg sync.WaitGroup
			wg.Add(1)

			ctrl := gomock.NewController(t)
			identityer := NewMockidentityer(ctrl)
			identityer.EXPECT().Read(gomock.Any(), gomock.Any(), gomock.Any(),
				gomock.Any()).Return(test.inpIdentity, test.inpOTP,
				test.inpIdentityErr).Times(test.inpIdentityTimes)

			cacher := cache.NewMockCacher[int64](ctrl)
			cacher.EXPECT().Incr(gomock.Any(), gomock.Any()).Return(int64(5),
				test.inpIncrErr).Times(test.inpIncrTimes)
			cacher.EXPECT().SetIfNotExistTTL(gomock.Any(), gomock.Any(),
				int64(1), test.inpExpire).Return(test.inpSetIfNotExistTTLErr).
				Times(test.inpSetIfNotExistTTLTimes)

			apper := NewMockapper(ctrl)
			apper.EXPECT().Read(gomock.Any(), gomock.Any(), gomock.Any()).
				Return(test.inpApp, test.inpAppErr).Times(test.inpAppTimes)

			notifier := notify.NewMockNotifier(ctrl)
			notifier.EXPECT().SMS(gomock.Any(),
				smsIdentity.GetSmsMethod().GetPhone(), app.GetDisplayName(), "861821").
				DoAndReturn(func(_ any, _ any, _ any, _ any) error {
					defer wg.Done()

					return test.inpSMSErr
				}).Times(test.inpSMSTimes)
			notifier.EXPECT().Pushover(gomock.Any(),
				pushoverIdentity.GetPushoverMethod().GetPushoverKey(),
				app.GetDisplayName(), "861821").DoAndReturn(func(
				_ any, _ any, _ any, _ any,
			) error {
				defer wg.Done()

				return test.inpPushoverErr
			}).Times(test.inpPushoverTimes)
			notifier.EXPECT().Email(gomock.Any(), app.GetDisplayName(), app.GetEmail(),
				emailIdentity.GetEmailMethod().GetEmail(), gomock.Any(),
				gomock.Any(), gomock.Any()).DoAndReturn(func(
				_ any, _ any, _ any, _ any, _ any, _ any, _ any,
			) error {
				defer wg.Done()

				return test.inpEmailErr
			}).Times(test.inpEmailTimes)

			eventer := NewMockeventer(ctrl)
			eventer.EXPECT().Create(gomock.Any(), gomock.Any()).
				Return(errTestProc).AnyTimes()

			not := Notifier{
				appDAO:   apper,
				identDAO: identityer,
				evDAO:    eventer,
				cache:    cacher,

				notQueue: nInQueue,
				nInSub:   nInSub,

				notify: notifier,
			}
			go func() {
				not.notifyMessages()
			}()

			bNIn := []byte{0x00}
			if test.inpNIn != nil {
				bNIn, err = proto.Marshal(test.inpNIn)
				require.NoError(t, err)
				t.Logf("bNIn: %s", bNIn)
			}

			require.NoError(t, nInQueue.Publish("", bNIn))
			if test.inpNotifyTimes > 0 {
				wg.Wait()
			} else {
				// If the success mode isn't supported by WaitGroup operation,
				// give it time to traverse the code.
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

func TestGenTemplates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		inpApp      *api.App
		inpPasscode string
		resSubj     string
		resBody     string
		resHTMLBody string
		err         string
	}{
		{
			&api.App{}, "", "", "", "", "",
		},
		{
			api.App_builder{SubjectTemplate: `{{if`}.Build(), "", "", "", "",
			"unclosed action",
		},
		{
			api.App_builder{TextBodyTemplate: `{{if`}.Build(), "", "", "", "",
			"unclosed action",
		},
		{
			api.App_builder{HtmlBodyTemplate: []byte(`{{if`)}.Build(), "", "",
			"", "", "unclosed action",
		},
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("Can generate %+v", test), func(t *testing.T) {
			t.Parallel()

			subj, body, htmlBody, err := genTemplates(test.inpApp,
				test.inpPasscode)
			t.Logf("subj, body, htmlBody, err: %v, %v, %v, %v", subj, body,
				htmlBody, err)
			require.Equal(t, test.resSubj, subj)
			require.Equal(t, test.resBody, body)
			require.Equal(t, test.resHTMLBody, htmlBody)
			if test.err == "" {
				require.NoError(t, err)
			} else {
				require.Contains(t, err.Error(), test.err)
			}
		})
	}
}
