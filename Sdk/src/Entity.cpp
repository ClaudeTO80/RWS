/**
 * @file Entity.cpp
 * @brief Implementation of the authentication entities and of EntityJsonSerializer.
 */
#include "RwsSdk/Entity.h"

namespace
{
	using Value = TK4CPP::JSON::Value;
}

void rws::EntityJsonSerializer::visit(Role& element)
{
	Value::Object obj;
	obj.emplace("name", Value(element.getName()));
	obj.emplace("descr", Value(element.getDescr()));
	m_current = Value(std::move(obj));
}

void rws::EntityJsonSerializer::visit(User& element)
{
	Value::Object obj;
	obj.emplace("name", Value(element.getName()));
	obj.emplace("descr", Value(element.getDescr()));
	element.getRoles()->accept(*this);
	obj.emplace("roles", m_current);
	m_current = Value(std::move(obj));
}

void rws::EntityJsonSerializer::visit(Group& element)
{
	Value::Object obj;
	obj.emplace("name", Value(element.getName()));
	obj.emplace("descr", Value(element.getDescr()));
	element.getUsers()->accept(*this);
	obj.emplace("users", m_current);
	m_current = Value(std::move(obj));
}

void rws::EntityJsonSerializer::visit(RoleSet& element)
{
	Value::Array arr;
	for (auto& [name, role] : element)
	{
		role->accept(*this);
		arr.push_back(m_current);
	}
	m_current = Value(std::move(arr));
}

void rws::EntityJsonSerializer::visit(UserSet& element)
{
	Value::Array arr;
	for (auto& [name, user] : element)
	{
		user->accept(*this);
		arr.push_back(m_current);
	}
	m_current = Value(std::move(arr));
}

void rws::EntityJsonSerializer::visit(GroupSet& element)
{
	Value::Array arr;
	for (auto& [name, group] : element)
	{
		group->accept(*this);
		arr.push_back(m_current);
	}
	m_current = Value(std::move(arr));
}

rws::Entity::Entity(const std::string& name)
	: m_name(name)
{
}

rws::Entity::Entity(const std::string& name, const std::string& descr)
	: m_name(name), m_descr(descr)
{
}

const std::string& rws::Entity::getName()
{
	return m_name;
}

const std::string& rws::Entity::getDescr()
{
	return m_descr;
}

void rws::Entity::setDescr(const std::string& descr)
{
	m_descr = descr;
}

std::shared_ptr<rws::RoleSet> rws::User::getRoles()
{
	return m_roles;
}

bool rws::User::hasRole(const std::string& rolename)
{
	return m_roles->has(rolename);
}

bool rws::User::addRole(std::shared_ptr<Role> role)
{
	if (hasRole(role->getName()))
		return false;

	m_roles->add(role);
	return true;
}

void rws::User::accept(EntitySerializer& visitor)
{
	visitor.visit(*this);
}

void rws::Role::accept(EntitySerializer& visitor)
{
	visitor.visit(*this);
}

void rws::RoleSet::accept(EntitySerializer& visitor)
{
	visitor.visit(*this);
}

void rws::UserSet::accept(EntitySerializer& visitor)
{
	visitor.visit(*this);
}

std::shared_ptr<rws::UserSet> rws::Group::getUsers()
{
	return m_users;
}

bool rws::Group::hasUser(const std::string& username)
{
	return m_users->has(username);
}

bool rws::Group::addUser(std::shared_ptr<User> user)
{
	if (hasUser(user->getName()))
		return false;

	m_users->add(user);
	return true;
}

void rws::Group::accept(EntitySerializer& visitor)
{
	visitor.visit(*this);
}

void rws::GroupSet::accept(EntitySerializer& visitor)
{
	visitor.visit(*this);
}
