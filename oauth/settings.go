package oauth

import (
	"time"

	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// manager returns who is asking and in which org, and whether they may see and
// end connections there: an owner, or with no orgs the user, and never a demo.
func (s *Server) manager(c *fiber.Ctx) (userID, orgID uuid.UUID, ok bool, err error) {
	userID = s.cfg.UserID(c)
	if s.cfg.Store.o.Orgs {
		orgID = s.cfg.OrgID(c)
	}
	ok, err = s.cfg.Store.allowed(c.UserContext(), s.cfg.DB, userID, orgID)
	return userID, orgID, ok, err
}

// Section is the Settings part: the connector address and the connected apps,
// each with a Disconnect button. With orgs the address is the current org's
// own. It is nil for someone who can't connect one.
func (s *Server) Section(c *fiber.Ctx) (templ.Component, error) {
	userID, orgID, ok, err := s.manager(c)
	if err != nil || !ok {
		return nil, err
	}
	grants, err := s.cfg.Store.list(c.UserContext(), s.cfg.DB, userID, orgID, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	zone := time.UTC
	if s.cfg.Zone != nil {
		zone = s.cfg.Zone(c)
	}
	data := sectionData{URL: s.resource(), Grants: grants, ShowUser: s.cfg.Store.o.Orgs, Location: zone}
	if s.cfg.Store.o.Orgs {
		data.URL = s.orgResource(orgID)
		if data.Org, err = s.orgName(c.UserContext(), orgID); err != nil {
			return nil, err
		}
	}
	return section(data), nil
}

func (s *Server) disconnect(c *fiber.Ctx) error {
	userID, orgID, ok, err := s.manager(c)
	if err != nil {
		return err
	}
	if !ok {
		return fiber.NewError(fiber.StatusForbidden, "Only an owner can disconnect an app.")
	}
	found := false
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		if found, err = s.cfg.Store.revoke(c.UserContext(), s.cfg.DB, id, userID, orgID, s.cfg.Now()); err != nil {
			return err
		}
	}
	if !found {
		return fiber.NewError(fiber.StatusNotFound, "That app is not connected.")
	}
	return c.Redirect("/settings", fiber.StatusSeeOther)
}
